import csv

REQUIRED_FIELDS = {
    "rule_id",
    "source",
    "destination",
    "port",
    "protocol",
    "action",
    "logging"
}

OPTIONAL_FIELDS = {
    "description",
    "hit_count",
    "last_used"
}

LOWERCASE_FIELDS = {
    "source",
    "destination",
    "port",
    "protocol",
    "action",
    "logging"
}


def parse_rules(filename):

    rules = []

    with open(
        filename,
        "r",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        reader = csv.DictReader(file)

        if not reader.fieldnames:
            raise ValueError("CSV file is empty or has no header.")

        # Normalize CSV column names
        reader.fieldnames = [
            name.strip().lower() if name else ""
            for name in reader.fieldnames
        ]

        # Check duplicate column names
        if len(reader.fieldnames) != len(set(reader.fieldnames)):
            raise ValueError("Duplicate CSV column names detected.")

        # Validate required columns
        if not REQUIRED_FIELDS.issubset(reader.fieldnames):
            missing = REQUIRED_FIELDS - set(reader.fieldnames)

            raise ValueError(
                f"Missing required CSV columns: {', '.join(sorted(missing))}"
            )

        for row_number, row in enumerate(reader, start=2):

            # Reject rows with extra CSV values
            if None in row:
                raise ValueError(
                    f"Too many values in CSV row {row_number}."
                )

            # Skip completely empty rows
            if all(
                value is None or not str(value).strip()
                for value in row.values()
            ):
                continue

            rule = {}

            # Process required and optional fields
            for key in REQUIRED_FIELDS | (OPTIONAL_FIELDS & set(reader.fieldnames)):

                value = row.get(key)

                value = "" if value is None else str(value).strip()

                if key in LOWERCASE_FIELDS:
                    value = value.lower()

                rule[key] = value

            # Validate firewall action
            if rule["action"] not in ("allow", "deny"):
                raise ValueError(
                    f"Invalid action in CSV row {row_number}: "
                    f"{rule['action']}"
                )

            # Validate optional hit count
            if "hit_count" in rule and rule["hit_count"]:

                try:
                    rule["hit_count"] = int(rule["hit_count"])

                except ValueError:
                    raise ValueError(
                        f"Invalid hit_count in CSV row {row_number}."
                    )

                if rule["hit_count"] < 0:
                    raise ValueError(
                        f"Negative hit_count in CSV row {row_number}."
                    )

            else:
                rule["hit_count"] = None

            rules.append(rule)

    return rules
