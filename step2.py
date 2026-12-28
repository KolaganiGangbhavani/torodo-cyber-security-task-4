import json, os

for f in os.listdir("sboms"):
    data = json.load(open("sboms/" + f))
    print("\nAPP:", data["metadata"]["component"]["name"])
    for c in data["components"]:
        print("-", c["name"], c.get("version", ""))