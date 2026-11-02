import json
import re
from typing import Any

from langchain_core.messages import AIMessage, HumanMessage
from langchain_core.prompts import ChatPromptTemplate

from evaluation.common import AFFECTED_DEFINITION, ROOT, RAGSystem, load_questions
from neo4j_db import Neo4jConnection

WRITE_CLAUSES = re.compile(r'\b(CREATE|MERGE|DELETE|DETACH|SET|REMOVE|DROP|FOREACH|LOAD\s+CSV)\b'
                           r'|apoc\.(create|merge|refactor|periodic|do)\b', re.I)
STRING_LITERAL = re.compile(r'"(?:[^"\\]|\\.)*"|\'(?:[^\'\\]|\\.)*\'')
CODE_FENCE = re.compile(r'^```(?:cypher)?\s*|\s*```$', re.I)

CYPHER_GENERATION_TEMPLATE = """Task: Generate a Cypher statement to query a graph database.
Instructions:
Use only the node labels, relationship types and properties in the schema.
Write a single read-only query. Return the ids and properties needed to answer the question.

Schema:
{schema}

About the data:
- (:PackageVersion {{id, name, version}}) is one version of a Python package; id is "name@version",
  e.g. "scrapy@2.5.0". The question writes it as "scrapy 2.5.0". Applications also have the label :Application.
- (a:PackageVersion)-[:DEPENDS_ON {{requirement, resolved_in}}]->(b:PackageVersion): a depends directly on b.
  requirement is the version range a requires ("*" means any version).
  resolved_in lists the ids of the applications whose installation contains this edge. When following
  dependencies from an application, follow only edges whose resolved_in contains that application's id,
  on every hop: filter the path with all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR a.id IN r.resolved_in)
  (only DEPENDS_ON edges have resolved_in).
- (p:PackageVersion)-[:AFFECTED_BY {{fixed_in}}]->(v:Vulnerability {{id, aliases, title, details, severity, url}}):
  advisory v affects package version p; fixed_in lists the versions that fix it.
- {affected_definition}
- Versions are stored as text, so comparing them with < or > is not reliable.
- To search advisory texts, use toLower(v.title) CONTAINS ... or toLower(v.details) CONTAINS ...

Note: Do not include any explanations or apologies in your responses.
Do not include any text except the generated Cypher statement.

Examples: Here are a few examples of generated Cypher statements for particular questions:

# Which packages does scrapy 2.5.0 depend on directly?
MATCH (a:Application {{id: "scrapy@2.5.0"}})-[r:DEPENDS_ON]->(d:PackageVersion)
WHERE a.id IN r.resolved_in
RETURN d.id AS package, r.requirement AS requirement

# Which advisories affect any package version scrapy 2.5.0 contains, and through which chain?
MATCH path = (a:Application {{id: "scrapy@2.5.0"}})-[:DEPENDS_ON*0..]->(p:PackageVersion)-[:AFFECTED_BY]->(v:Vulnerability)
WHERE all(r IN relationships(path) WHERE type(r) <> 'DEPENDS_ON' OR a.id IN r.resolved_in)
RETURN v.id AS advisory, p.id AS package, [n IN nodes(path) | n.id] AS chain

# Which advisories affect urllib3 2.0.7, and which versions fix them?
MATCH (p:PackageVersion {{id: "urllib3@2.0.7"}})-[a:AFFECTED_BY]->(v:Vulnerability)
RETURN v.id AS advisory, v.title AS title, a.fixed_in AS fixed_in

# Which advisories mention cookies in their title?
MATCH (v:Vulnerability) WHERE toLower(v.title) CONTAINS "cookie"
RETURN v.id AS advisory, v.title AS title

The question is:
{question}"""


class Text2CypherSystem(RAGSystem):
    name = 'text2cypher'
    intro = ('You answer questions about Python applications, their dependencies and security '
             'advisories, using the result of a database query: the Cypher query that was run and '
             'the rows it returned. An empty or partial result does not prove that something does '
             'not exist: the query itself may have been incomplete.')
    context_label = 'Result'
    extra_fields = ('cypher', 'cypher_error')

    def __init__(self):
        super().__init__()
        settings = self.config['text2cypher']
        self.graph = Neo4jConnection(refresh_schema=False).graph
        self.schema = (ROOT / settings['schema_path']).read_text()
        self.max_rows, self.max_chars = settings['max_result_rows'], settings['max_result_chars']
        self.max_retries = settings['max_retries']
        self.known_ids = {r['id'] for r in self.graph.query(
            'MATCH (n) WHERE n:PackageVersion OR n:Vulnerability RETURN n.id AS id')}
        self.cypher_prompt = ChatPromptTemplate.from_template(CYPHER_GENERATION_TEMPLATE).partial(
            affected_definition=AFFECTED_DEFINITION, schema=self.schema)

    def run_cypher(self, cypher: str) -> tuple[list[dict], str | None]:
        try:
            if WRITE_CLAUSES.search(STRING_LITERAL.sub('""', cypher)):
                raise ValueError('refused: the query would write to the database')
            return self.graph.query(cypher, session_params={'default_access_mode': 'READ'})[:self.max_rows], None
        except Exception as e:
            return [], f'{type(e).__name__}: {e}'

    def ids_in(self, value, found: dict | None = None) -> list[str]:
        found = {} if found is None else found
        if isinstance(value, str) and value in self.known_ids:
            found[value] = None
        elif isinstance(value, dict):
            self.ids_in(list(value.values()), found)
        elif isinstance(value, (list, tuple)):
            for v in value:
                self.ids_in(v, found)
        return list(found)

    def retrieve(self, question: str) -> dict[str, Any]:
        messages = self.cypher_prompt.format_messages(question=question)
        usage = {'input_tokens': 0, 'output_tokens': 0}
        for attempt in range(self.max_retries + 1):
            reply = self.llm.invoke(messages)
            for key in usage:
                usage[key] += (reply.usage_metadata or {}).get(key, 0)
            cypher = CODE_FENCE.sub('', reply.content.strip()).strip()
            rows, error = self.run_cypher(cypher)
            if not error:
                break
            messages += [AIMessage(reply.content),
                         HumanMessage(f'The query failed: {error}\nWrite a corrected query. Return only the Cypher.')]
        result = f'the query failed: {error}' if error else \
            f'{len(rows)} rows\n' + json.dumps(rows, ensure_ascii=False, default=str)[:self.max_chars]
        context = f'Query:\n{cypher}\n\n{result}'
        return {'context': context, 'usage': usage, 'llm_calls': attempt + 1, 'cypher': cypher, 'cypher_error': error,
                'retrieved_context_ids': self.ids_in(rows), 'retrieved_contexts': [context]}


def main():
    system = Text2CypherSystem()
    for q in load_questions():
        result = system.query(q['user_input'])
        print(f"\n{q['id']}: {q['user_input']}\n  cypher: {result['cypher']}")
        if result['cypher_error']:
            print(f"  query error: {result['cypher_error']}")
        print(f"  → {result['answer']}\n  prediction: {result['prediction']}  |  label: {q['label']}")


if __name__ == '__main__':
    main()
