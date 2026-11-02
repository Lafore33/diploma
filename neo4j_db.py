import os
from dotenv import load_dotenv

load_dotenv(override=True)
from langchain_neo4j import Neo4jGraph


class Neo4jConnection:
    def __init__(self, refresh_schema: bool = True):
        self.uri = os.getenv("NEO4J_URI")
        self.username = os.getenv("NEO4J_USERNAME")
        self.password = os.getenv("NEO4J_PASSWORD")
        self.graph = Neo4jGraph(url=self.uri,
                                username=self.username,
                                password=self.password,
                                refresh_schema=refresh_schema)

    def close(self):
        self.graph.close()

if __name__ == "__main__":
    neo4j_conn = Neo4jConnection()
    print(neo4j_conn.graph)