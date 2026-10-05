import requests
from urllib.parse import quote

def get_dependencies(name: str, version: str, system: str = "PYPI") -> dict:
    url = (f"https://api.deps.dev/v3/systems/{system}/packages/"
           f"{quote(name, safe='')}/versions/{quote(version, safe='')}:dependencies")
    r = requests.get(url, timeout=30)
    r.raise_for_status()
    return r.json()

data = get_dependencies("flask", "3.0.3")
print(*data.items(), sep='\n')
# print(data["nodes"][:3])   # list of {versionKey, relation, ...}
# print(data["edges"][:3])   # list of {fromNode, toNode, requirement}