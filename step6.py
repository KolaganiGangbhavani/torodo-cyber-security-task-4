import json, os, sys, csv
sys.path.insert(0, "starter")
from vulntriage.versions import compare, normalise_name

feed = json.load(open("advisories/opa-feed.json"))
advisories = feed["advisories"]

exploited = set()
for row in csv.DictReader(open("advisories/exploited.csv")):
    exploited.add(row["advisory_id"])

exposure = {}
for row in csv.DictReader(open("assets.csv")):
    exposure[row["app"]] = row["exposure"]

findings = []

for f in sorted(os.listdir("sboms")):
    data = json.load(open("sboms/" + f))
    program = data["metadata"]["component"]["name"]
    for part in data["components"]:
        if "version" not in part or "purl" not in part:
            continue
        eco = part["purl"].split(":")[1].split("/")[0]
        name, version = part["name"], part["version"]
        for adv in advisories:
            for aff in adv.get("affected", []):
                pkg = aff["package"]
                if pkg["ecosystem"] != eco:
                    continue
                if normalise_name(eco, pkg["name"]) != normalise_name(eco, name):
                    continue
                for r in aff.get("ranges", []):
                    start, fixed = None, "-"
                    for event in r.get("events", []) + [{}]:
                        if "introduced" in event:
                            start, fixed = event["introduced"], "-"
                        elif "fixed" in event or "last_affected" in event or not event:
                            end = event.get("fixed") or event.get("last_affected")
                            if start is not None:
                                after = start == "0" or compare(eco, version, start) >= 0
                                if "fixed" in event:
                                    before = compare(eco, version, end) < 0
                                    fixed = end
                                elif "last_affected" in event:
                                    before = compare(eco, version, end) <= 0
                                else:
                                    before = True
                                if after and before:
                                    findings.append((program, name, version, adv["id"], fixed))
                            start = None

order = {"internet": 0, "partner": 1, "internal": 2}
findings.sort(key=lambda x: (x[3] not in exploited, order.get(exposure.get(x[0], ""), 3)))

for program, name, version, adv_id, fixed in findings:
    print(program, name, version, adv_id, fixed, "EXPLOITED" if adv_id in exploited else "-", exposure.get(program, "-"))