EMPTY_VALUES = {
    "",
    "Unknown",
    None
}

FIELDS = {
    "user": "USER",
    "host": "HOST",
    "source_ip": "IP"
}


class Anonymiser:

    def __init__(self):

        self.mappings = {
            field: {}
            for field in FIELDS
        }

    def replace(self, field, value):

        if value in EMPTY_VALUES:
            return value

        mapping = self.mappings[field]

        if value not in mapping:
            mapping[value] = (
                f"{FIELDS[field]}_{len(mapping) + 1:03d}"
            )

        return mapping[value]

    def anonymise_event(self, event):

        anonymised = dict(event)

        for field in FIELDS:
            if field in anonymised:
                anonymised[field] = self.replace(
                    field,
                    anonymised[field]
                )

        return anonymised

    def lookup(self, field, value):

        return self.mappings[field].get(
            value,
            value
        )


def anonymise_events(events):

    anonymiser = Anonymiser()

    anonymised_events = [
        anonymiser.anonymise_event(event)
        for event in events
    ]

    return anonymised_events, anonymiser
