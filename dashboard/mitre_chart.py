from collections import Counter


def get_mitre_counts(alerts):

    counts = Counter(
        alert["mitre"]
        for alert in alerts
    )

    names = {}

    for alert in alerts:
        names.setdefault(
            alert["mitre"],
            alert["type"]
        )

    return [
        {
            "technique": technique,
            "name": names[technique],
            "count": count
        }
        for technique, count in counts.most_common()
    ]
