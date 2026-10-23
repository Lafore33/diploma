import json
from dataset.config import DATASET_DIR, GRAPH_PATH, SCHEMA_PATH
from collections import defaultdict
from neo4j_db import Neo4jConnection

MAX_HOPS = 6

SCHEMA = [
    'CREATE CONSTRAINT package_id IF NOT EXISTS FOR (p:PackageVersion) REQUIRE p.id IS UNIQUE',
    'CREATE CONSTRAINT vulnerability_id IF NOT EXISTS FOR (v:Vulnerability) REQUIRE v.id IS UNIQUE',
    'CREATE INDEX package_name IF NOT EXISTS FOR (p:PackageVersion) ON (p.name)',
]

LOAD_PACKAGES = """
    UNWIND $rows AS row
    MERGE (p:PackageVersion {id: row.id})
    SET p.name = row.name, p.version = row.version
"""
MARK_APPLICATIONS = """
    UNWIND $ids AS id
    MATCH (p:PackageVersion {id: id})
    SET p:Application
"""
LOAD_VULNERABILITIES = """
    UNWIND $rows AS row
    MERGE (v:Vulnerability {id: row.id})
    SET v.aliases = row.aliases, v.title = row.title, v.details = row.details,
        v.severity = row.severity, v.url = row.url
"""
LOAD_DEPENDS_ON = """
    UNWIND $rows AS row
    MATCH (a:PackageVersion {id: row.source})
    MATCH (b:PackageVersion {id: row.target})
    MERGE (a)-[r:DEPENDS_ON]->(b)
    SET r.requirement = row.requirement, r.resolved_in = row.resolved_in
"""
LOAD_AFFECTED_BY = """
    UNWIND $rows AS row
    MATCH (p:PackageVersion {id: row.package})
    MATCH (v:Vulnerability {id: row.vulnerability})
    MERGE (p)-[r:AFFECTED_BY]->(v)
    SET r.fixed_in = row.fixed_in
"""


def load(graph, data: dict):
    graph.query('MATCH (n) DETACH DELETE n')
    for statement in SCHEMA:
        graph.query(statement)
    graph.query(LOAD_PACKAGES, params={'rows': data['packages']})
    graph.query(MARK_APPLICATIONS, params={'ids': [p['id'] for p in data['packages'] if p['is_application']]})
    graph.query(LOAD_VULNERABILITIES, params={'rows': data['vulnerabilities']})
    graph.query(LOAD_DEPENDS_ON, params={'rows': data['depends_on']})
    graph.query(LOAD_AFFECTED_BY, params={'rows': data['affected_by']})


def expected_pairs(data: dict) -> int:
    children = defaultdict(list)
    for edge in data['depends_on']:
        for app in edge['resolved_in']:
            children[(app, edge['source'])].append(edge['target'])
    vulns = defaultdict(set)
    for link in data['affected_by']:
        vulns[link['package']].add(link['vulnerability'])
    pairs = set()
    for app in (p['id'] for p in data['packages'] if p['is_application']):
        seen, todo = {app}, [app]
        while todo:
            node = todo.pop()
            pairs |= {(app, v) for v in vulns[node]}
            for child in children[(app, node)]:
                if child not in seen:
                    seen.add(child)
                    todo.append(child)
    return len(pairs)


def checks(data: dict) -> list[tuple[str, str, object]]:
    return [
        ('PackageVersion nodes', 'MATCH (n:PackageVersion) RETURN count(n) AS value', len(data['packages'])),
        ('Application nodes', 'MATCH (n:Application) RETURN count(n) AS value',
         sum(1 for p in data['packages'] if p['is_application'])),
        ('Vulnerability nodes', 'MATCH (n:Vulnerability) RETURN count(n) AS value', len(data['vulnerabilities'])),
        ('DEPENDS_ON', 'MATCH ()-[r:DEPENDS_ON]->() RETURN count(r) AS value', len(data['depends_on'])),
        ('AFFECTED_BY', 'MATCH ()-[r:AFFECTED_BY]->() RETURN count(r) AS value', len(data['affected_by'])),
        ('(application, vulnerability) pairs', f"""
            MATCH (a:Application)
            MATCH p = (a)-[:DEPENDS_ON*0..{MAX_HOPS}]->(n)
            WHERE all(r IN relationships(p) WHERE a.id IN r.resolved_in)
            WITH DISTINCT a, n
            MATCH (n)-[:AFFECTED_BY]->(v:Vulnerability)
            RETURN count(DISTINCT [a.id, v.id]) AS value""", expected_pairs(data)),
        ('twisted -> h2 exists only in scrapy', """
            MATCH (:PackageVersion {id: 'twisted@23.10.0'})-[r:DEPENDS_ON]->(:PackageVersion {name: 'h2'})
            RETURN r.resolved_in AS value""", ['scrapy@2.5.0']),
        ('scrapyd does not reach h2', f"""
            MATCH (a:Application {{id: 'scrapyd@1.4.3'}})
            OPTIONAL MATCH p = (a)-[:DEPENDS_ON*1..{MAX_HOPS}]->(:PackageVersion {{name: 'h2'}})
            WHERE all(r IN relationships(p) WHERE a.id IN r.resolved_in)
            RETURN count(p) AS value""", 0),
    ]


def main():
    data = json.loads(GRAPH_PATH.read_text())
    conn = Neo4jConnection()
    try:
        print(f'loading {GRAPH_PATH.name} into {conn.uri}')
        load(conn.graph, data)

        print('checking the database against graph.json:')
        all_ok = True
        for name, query, expected in checks(data):
            got = conn.graph.query(query)[0]['value']
            all_ok &= got == expected
            print(f"  {'ok' if got == expected else 'MISMATCH':8} {name}: {got} (expected {expected})")
        if not all_ok:
            raise SystemExit('the database does not match graph.json')

        conn.graph.refresh_schema()
        SCHEMA_PATH.write_text(conn.graph.schema)
        print(f'schema for Text2Cypher saved to {SCHEMA_PATH.relative_to(DATASET_DIR)}')
    finally:
        conn.close()


if __name__ == '__main__':
    main()