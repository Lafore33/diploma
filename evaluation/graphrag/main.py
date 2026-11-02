from typing import Any

from evaluation.common import load_questions
from evaluation.vectorrag.main import VectorRAGSystem

FROM_ADVISORIES = """
UNWIND $ids AS vid
MATCH (pkg:PackageVersion)-[aff:AFFECTED_BY]->(v:Vulnerability {id: vid})
MATCH (app:Application)
MATCH path = SHORTEST 1 (app)(()-[r:DEPENDS_ON WHERE app.id IN r.resolved_in]->()){0,}(pkg)
OPTIONAL MATCH (parent:PackageVersion)-[d:DEPENDS_ON]->(pkg) WHERE app.id IN d.resolved_in
RETURN v.id AS advisory, pkg.id AS package, aff.fixed_in AS fixed_in, app.id AS application,
       [n IN nodes(path) | n.id] AS chain,
       [p IN collect(DISTINCT {parent: parent.id, requires: d.requirement}) WHERE p.parent IS NOT NULL] AS parents
ORDER BY advisory, package, application
"""

FROM_PACKAGES = """
UNWIND $ids AS pid
MATCH (pkg:PackageVersion {id: pid})
MATCH (app:Application) WHERE app <> pkg
MATCH path = SHORTEST 1 (app)(()-[r:DEPENDS_ON WHERE app.id IN r.resolved_in]->()){1,}(pkg)
RETURN pkg.id AS package, app.id AS application, [n IN nodes(path) | n.id] AS chain
ORDER BY package, application
"""


class HybridGraphRAGSystem(VectorRAGSystem):
    name = 'hybrid_graphrag'
    intro = ('You answer questions about Python applications, their dependencies and security '
             'advisories, using two kinds of information: documents found by search (package '
             'versions and advisories), and graph facts obtained by following the dependency graph '
             'from the advisories and packages among those documents. The graph facts list every '
             'application that contains the package versions they describe.')
    extra_fields = ('graph_facts', 'search_context_ids')

    def __init__(self):
        super().__init__()
        self.applications = {r['id'] for r in self.graph.query('MATCH (a:Application) RETURN a.id AS id')}

    def expand(self, ids: list[str]) -> tuple[list[dict], list[dict]]:
        advisories = [i for i in ids if '@' not in i]
        packages = [i for i in ids if '@' in i and i not in self.applications]
        from_advisories = self.graph.query(FROM_ADVISORIES, params={'ids': advisories}) if advisories else []
        from_packages = self.graph.query(FROM_PACKAGES, params={'ids': packages}) if packages else []
        return from_advisories, from_packages

    @staticmethod
    def format_facts(from_advisories: list[dict], from_packages: list[dict]) -> str:
        lines = []
        for row in from_advisories:
            fixed = ', '.join(row['fixed_in']) or 'no fixed version listed'
            name = row['package'].split('@')[0]
            ranges = '; '.join(f"{p['parent']} requires {name} {p['requires']}" for p in row['parents']) \
                or 'no parent (the application itself)'
            lines.append(f"{row['advisory']} affects {row['package']} (fixed in: {fixed}). "
                         f"{row['application']} contains it: {' -> '.join(row['chain'])}. "
                         f"In {row['application']}: {ranges}.")
        for row in from_packages:
            lines.append(f"{row['application']} contains {row['package']}: {' -> '.join(row['chain'])}.")
        return '\n'.join(lines) or '(none: no advisory or package among the documents)'

    def retrieve(self, question: str) -> dict[str, Any]:
        docs = self.search(question)
        ids = [d['id'] for d in docs]
        from_advisories, from_packages = self.expand(ids)
        facts = self.format_facts(from_advisories, from_packages)
        traversed = [i for row in from_advisories + from_packages for i in row['chain']]
        traversed += [p['parent'] for row in from_advisories for p in row['parents']]
        return {'context': '\n\n'.join(f"[{d['id']}]\n{d['text']}" for d in docs) + f"\n\nGraph facts:\n{facts}",
                'retrieved_context_ids': list(dict.fromkeys(ids + traversed)),
                'retrieved_contexts': [d['text'] for d in docs] + [facts],
                'graph_facts': len(from_advisories) + len(from_packages),
                'search_context_ids': ids}


def main():
    system = HybridGraphRAGSystem()
    for q in load_questions():
        result = system.query(q['user_input'])
        print(f"\n{q['id']}: {q['user_input']}")
        print(f"  retrieved: {result['retrieved_context_ids'][:12]}  graph facts: {result['graph_facts']}")
        print(f"  → {result['answer']}\n  prediction: {result['prediction']}  |  label: {q['label']}")


if __name__ == '__main__':
    main()
