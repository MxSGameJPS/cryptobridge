import json
import sys
import xml.etree.ElementTree as ET

ns = "{http://cyclonedx.org/schema/bom/1.6}"

def properties(element):
    return [
        {"name": item.attrib["name"], "value": item.text or ""}
        for item in element.findall(f"{ns}properties/{ns}property")
    ]

root = ET.parse(sys.argv[1]).getroot()
if root.tag != f"{ns}bom":
    raise ValueError("Expected CycloneDX 1.6 XML")
components = []
for item in root.findall(f"{ns}components/{ns}component"):
    crypto = item.find(f"{ns}cryptoProperties")
    if crypto is None:
        raise ValueError("Missing cryptographic properties")
    crypto_properties = {"assetType": crypto.findtext(f"{ns}assetType")}
    algorithm = crypto.find(f"{ns}algorithmProperties")
    if algorithm is not None:
        crypto_properties["algorithmProperties"] = {
            child.tag.removeprefix(ns): child.text for child in algorithm
        }
    occurrences = []
    for occurrence in item.findall(f"{ns}evidence/{ns}occurrences/{ns}occurrence"):
        entry = {"location": occurrence.findtext(f"{ns}location")}
        line = occurrence.findtext(f"{ns}line")
        if line is not None:
            entry["line"] = int(line)
        occurrences.append(entry)
    components.append({
        "type": item.attrib["type"], "bom-ref": item.attrib["bom-ref"],
        "name": item.findtext(f"{ns}name"), "properties": properties(item),
        "cryptoProperties": crypto_properties,
        **({"evidence": {"occurrences": occurrences}} if occurrences else {})
    })
metadata = root.find(f"{ns}metadata")
tools = [{"type": tool.attrib["type"], "name": tool.findtext(f"{ns}name"), "version": tool.findtext(f"{ns}version")}
         for tool in metadata.findall(f"{ns}tools/{ns}components/{ns}component")] if metadata is not None else []
timestamp = metadata.findtext(f"{ns}timestamp") if metadata is not None else None
print(json.dumps({
    "bomFormat": "CycloneDX", "specVersion": "1.6",
    "version": int(root.attrib["version"]), "components": components,
    "properties": properties(root),
    **({"serialNumber": root.attrib["serialNumber"]} if "serialNumber" in root.attrib else {}),
    **({"metadata": {"tools": {"components": tools}, **({"timestamp": timestamp} if timestamp else {})}} if metadata is not None else {})
}, indent=2))
