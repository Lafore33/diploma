from collections import defaultdict, deque


def own_children(graph: dict) -> dict:
    children = defaultdict(list)
    for e in graph['depends_on']:
        for app in e['resolved_in']:
            children[(app, e['source'])].append(e['target'])
    return children


def bfs_paths(start: str, children_of) -> dict[str, list[str]]:
    paths, queue = {start: [start]}, deque([start])
    while queue:
        node = queue.popleft()
        for child in sorted(children_of(node)):
            if child not in paths:
                paths[child] = paths[node] + [child]
                queue.append(child)
    return paths


def shortest_paths(start: str, children_of, ends) -> list[list[str]]:
    """Every shortest path from start to the nearest of ends (bfs_paths keeps only the first of them)."""
    dist, preds, queue = {start: 0}, defaultdict(list), deque([start])
    while queue:
        node = queue.popleft()
        for child in children_of(node):
            if child not in dist:
                dist[child] = dist[node] + 1
                queue.append(child)
            if dist[child] == dist[node] + 1:
                preds[child].append(node)
    nearest = min(dist[e] for e in ends)

    def back(node):
        return [[start]] if node == start else [p + [node] for pred in preds[node] for p in back(pred)]
    return [p for e in ends if dist[e] == nearest for p in back(e)]