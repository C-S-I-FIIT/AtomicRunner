import json

layers = {}
technique_object_holder = {
			"techniqueID": "",
			"tactic": "impact",
			"score": 0,
			"color": "",
			"comment": "",
			"enabled": True,
			"metadata": [],
			"links": [],
			"showSubtechniques": False
		}

def append_techniques_to_layer(technique_id: str, tactics: list[dict], success: int = 0, comment: str | None = None, layer_path="resources/example.json"):
	technique_object = technique_object_holder.copy()
	with open(layer_path, 'r') as f:
		layer_data = json.load(f)
		f.close()

	for tactic in tactics:
		technique_object["score"] = success
		technique_object["techniqueID"] = technique_id
		technique_object["tactic"] = tactic['phase_name']
		if comment:
			technique_object["comment"] = comment
		layer_data['techniques'].append(technique_object)

	with open(layer_path, 'w') as f:
		json.dump(layer_data, f, indent="\t")
		f.close()

def clear_techniques_from_layer(layer_path="resources/example.json"):
	with open(layer_path, 'r') as f:
		layer_data = json.load(f)
		f.close()
	layer_data['techniques'] = []
	with open(layer_path, 'w') as f:
		json.dump(layer_data, f, indent="\t")
		f.close()
