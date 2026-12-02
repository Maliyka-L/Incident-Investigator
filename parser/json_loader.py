import json


def load_json_events(filepath):
    """
    Load Windows event logs from a JSON file.
    """

    with open(filepath, "r", encoding="utf-8") as file:
        return json.load(file)