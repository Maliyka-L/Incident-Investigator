def group_incidents(alerts):

    incidents = {}

    for alert in alerts:

        user = alert.get(
            "user",
            "Unknown"
        )

        if user not in incidents:

            incidents[user] = {
                "user": user,
                "alerts": []
            }

        incidents[user]["alerts"].append(
            alert
        )

    return list(
        incidents.values()
    )