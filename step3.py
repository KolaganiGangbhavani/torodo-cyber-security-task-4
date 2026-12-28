import json

data = json.load(open("advisories/opa-feed.json"))

for a in data["advisories"]:
    for aff in a.get("affected", []):
        pkg = aff["package"]
        for r in aff.get("ranges", []):
            print(a["id"], pkg["ecosystem"], pkg["name"], r.get("events", []))