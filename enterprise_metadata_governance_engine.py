"""
enterprise_metadata_governance_engine.py
Reads platform_metadata.json and the Excel access matrix, then creates a
read-only CSV of field-permission findings.

Improvements:
- Fixes module labels like "Personnels (Personnels)"
- Uses exact matching first
- Uses high-confidence fuzzy matching second
- Uses exact reviewed API-name overrides for grouped modules
- Flags ambiguous fuzzy matches instead of guessing
- Deduplicates profile/module/field targets across overlapping groups
- Applies SEC-01 Operations Manager special rules exactly
"""

import csv
import difflib
import json
import re
import sys
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from xml.etree import ElementTree as ET

from common import (
    FIELD_SHEET,
    METADATA_FILE,
    MODULE_SHEET,
    OUTPUT_DIR,
    PERMISSION_LABEL,
    PERMISSION_MAP,
    PROFILE_MAP,
    WORKBOOK_NAME,
    normalize,
)

FUZZY_THRESHOLD = 0.90
AMBIGUITY_MARGIN = 0.03

STOP_WORDS = {
    "and", "or", "the", "of", "to", "for", "with", "only",
    "status", "field", "fields", "information", "details",
    "record", "records", "data", "date", "dates",
}

SYNONYMS = {
    "classifications": "classification",
    "managed_items": "managed_item",
    "documents": "document",
    "allergies": "allergy",
    "consents": "consent",
    "authorizations": "authorization",
    "insurance": "insurance",
    "emergency": "emergency",
    "photos": "photo",
    "releases": "release",
    "references": "reference",
}


# ============================================================
# BUSINESS GROUP OVERRIDES
# These matrix groups describe collections of fields rather
# than one exact field. Values may be exact API names or
# business keywords used against live platform field metadata.
# ============================================================

FIELD_GROUP_DEFINITIONS = {
    # FG-1: Current Managed_Items is a related-list module. These are all
    # five business fields in that module; system/audit fields are excluded.
    ("FG-1", "Current_Items"): [
        "Managed_Item",
        "Item_Value",
        "Item_Type",
        "Effective_Time",
        "Business_Purpose",
    ],

    # FG-5: Only fields clearly related to sensitive consent/authorization
    # handling are included. Generic fields such as Status, File_Link,
    # Record_Image, Document_Type, and Expiration_Date are deliberately
    # excluded until a business owner confirms them.
    ("FG-5", "Business_Documents"): [
        "Sensitive_Document_Fag",
        "Consent_Status",
        "Authorization_Type",
        "Disclosure_Method_ROI",
        "Includes_Part_2_boolean",
    ],

    # FG-6: Exact financial/grant fields. Campaign_Source is deliberately
    # excluded because it is marketing attribution, not a donor aggregate.
    ("FG-6", "Projects"): [
        "Estimated_Budget",
        "Approved_Budget",
        "Project_Status",
        "Approval_Date",
        "Business_Unit",
        "Source_System",
    ],
}

# Exact fields that must never be selected by a broad override.
EXCLUDED_FIELD_GROUP_MEMBERS = {
    ("FG-5", "Business_Documents"): {
        "Record_Image",
        "File_Link",
        "Status",
        "Document_Type",
        "Expiration_Date",
    },
    ("FG-6", "Deals"): {
        "Campaign_Source",
    },
}



def permission_label(value):
    return PERMISSION_LABEL.get(value, str(value or ""))


def find_workbook():
    exact = Path(WORKBOOK_NAME)
    if exact.exists():
        return exact

    matches = list(Path(".").glob("sample_security_matrix*.xlsx"))

    if len(matches) == 1:
        return matches[0]

    if not matches:
        raise FileNotFoundError(f"Workbook not found: {WORKBOOK_NAME}")

    raise RuntimeError(
        "Multiple matching workbooks found. Set WORKBOOK_NAME exactly."
    )


def column_index(reference):
    letters = re.match(r"[A-Z]+", reference.upper()).group()
    result = 0

    for letter in letters:
        result = result * 26 + ord(letter) - 64

    return result - 1


def read_sheet(workbook_path, sheet_name):
    with zipfile.ZipFile(workbook_path) as archive:
        try:
            root = ET.fromstring(archive.read("xl/sharedStrings.xml"))
            ns = {"x": root.tag.split("}")[0].strip("{")}
            shared = [
                "".join(
                    node.text or ""
                    for node in item.findall(".//x:t", ns)
                )
                for item in root.findall("x:si", ns)
            ]
        except KeyError:
            shared = []

        workbook = ET.fromstring(archive.read("xl/workbook.xml"))
        rels = ET.fromstring(
            archive.read("xl/_rels/workbook.xml.rels")
        )

        ns = {"x": workbook.tag.split("}")[0].strip("{")}
        rel_map = {
            item.attrib["Id"]: item.attrib["Target"]
            for item in rels
        }

        rel_key = (
            "{http://schemas.openxmlformats.org/"
            "officeDocument/2006/relationships}id"
        )

        target = None

        for sheet in workbook.findall("x:sheets/x:sheet", ns):
            if sheet.attrib.get("name") == sheet_name:
                target = rel_map[sheet.attrib[rel_key]]
                break

        if target is None:
            raise ValueError(f"Worksheet not found: {sheet_name}")

        if target.startswith("/"):
            target = target.lstrip("/")
        elif not target.startswith("xl/"):
            target = "xl/" + target

        sheet_root = ET.fromstring(archive.read(target))

    ns = {"x": sheet_root.tag.split("}")[0].strip("{")}
    rows = []

    for row_node in sheet_root.findall(".//x:sheetData/x:row", ns):
        row = []

        for cell in row_node.findall("x:c", ns):
            index = column_index(cell.attrib.get("r", "A1"))

            while len(row) <= index:
                row.append("")

            cell_type = cell.attrib.get("t")
            value_node = cell.find("x:v", ns)

            if cell_type == "inlineStr":
                value = "".join(
                    node.text or ""
                    for node in cell.findall(".//x:t", ns)
                )
            elif value_node is None:
                value = ""
            elif cell_type == "s":
                value = shared[int(value_node.text)]
            else:
                value = value_node.text or ""

            row[index] = value.strip()

        rows.append(row)

    return rows


def split_items(value):
    return [
        item.strip()
        for item in re.split(r"[,;\n]+", value or "")
        if item.strip()
    ]


def module_candidates(value):
    """
    Return likely module names from text such as:
    Personnels (Personnels)
    """
    value = str(value or "").strip()
    results = [value]

    parenthetical = re.findall(r"\(([^()]*)\)", value)

    for item in parenthetical:
        if item.strip():
            results.append(item.strip())

    without_parentheses = re.sub(r"\s*\([^)]*\)", "", value).strip()

    if without_parentheses:
        results.append(without_parentheses)

    return list(dict.fromkeys(results))


def load_module_aliases(workbook_path):
    aliases = {}

    for row in read_sheet(workbook_path, MODULE_SHEET):
        if len(row) < 3:
            continue

        label = row[1].strip()
        api_name = row[2].strip()

        if not label or not api_name or normalize(api_name) == "apiname":
            continue

        for candidate in module_candidates(label):
            aliases[normalize(candidate)] = api_name

        aliases[normalize(api_name)] = api_name

    return aliases


def parse_rules(value):
    value = str(value or "").strip()

    if value.upper() in PERMISSION_MAP:
        return [(PERMISSION_MAP[value.upper()], [])]

    rules = []

    for code, qualifier in re.findall(
        r"(RW|RO|H)\s*(?:\(([^)]*)\))?",
        value,
        re.IGNORECASE,
    ):
        qualifier = (qualifier or "").lower()
        qualifier = qualifier.replace("only", "")
        qualifier = qualifier.replace("refs", "reference")
        qualifier = qualifier.replace("emerg", "emergency")

        keywords = [
            word
            for word in re.findall(r"[a-z0-9]+", qualifier)
            if len(word) > 2
        ]

        rules.append((PERMISSION_MAP[code.upper()], keywords))

    return rules


def load_policy(workbook_path):
    rows = read_sheet(workbook_path, FIELD_SHEET)

    header_index = next(
        index
        for index, row in enumerate(rows)
        if row and normalize(row[0]) == "group"
    )

    headers = rows[header_index]
    policies = []

    for row in rows[header_index + 1:]:
        if len(row) < 4 or not str(row[0]).startswith("FG-"):
            continue

        modules = split_items(row[2])
        representatives = split_items(row[3])

        for column in range(4, min(len(headers), len(row))):
            matrix_profile = headers[column].strip()
            matrix_value = row[column].strip()

            if not matrix_profile or not matrix_value:
                continue

            profiles = PROFILE_MAP.get(matrix_profile, [matrix_profile])

            if not profiles:
                continue

            rules = parse_rules(matrix_value)

            if not rules:
                continue

            policies.append({
                "group": row[0],
                "description": row[1] if len(row) > 1 else "",
                "modules": modules,
                "representatives": representatives,
                "profiles": profiles,
                "rules": rules,
                "matrix_value": matrix_value,
            })

    return policies


def unique_lookup(items, keys):
    lookup = {}

    for item in items:
        item_id = str(item.get("id", ""))

        for key in keys:
            value = item.get(key)

            if value:
                lookup.setdefault(normalize(value), {})[item_id] = item

    return {
        key: list(values.values())
        for key, values in lookup.items()
    }


def resolve_module(matrix_module, aliases, module_lookup):
    for candidate in module_candidates(matrix_module):
        alias = aliases.get(normalize(candidate), candidate)
        matches = module_lookup.get(normalize(alias), [])

        if len(matches) == 1:
            return matches[0]

        matches = module_lookup.get(normalize(candidate), [])

        if len(matches) == 1:
            return matches[0]

    return None


def field_names(field):
    return [
        ("api_name", field.get("api_name")),
        ("field_label", field.get("field_label")),
        ("display_label", field.get("display_label")),
    ]


def phrase_tokens(value):
    raw = re.findall(r"[a-z0-9]+", str(value or "").lower())
    cleaned = []

    for word in raw:
        word = SYNONYMS.get(word, word)

        if len(word) < 3 or word in STOP_WORDS:
            continue

        cleaned.append(word)

    return set(cleaned)


def fuzzy_score(field, representative):
    representative_key = normalize(representative)
    best = 0.0

    for _, candidate in field_names(field):
        candidate_key = normalize(candidate)

        if candidate_key:
            best = max(
                best,
                difflib.SequenceMatcher(
                    None,
                    candidate_key,
                    representative_key,
                ).ratio(),
            )

    return best


def keyword_group_matches(fields, representative):
    """
    Business phrases may describe several related fields.
    Match fields containing at least one meaningful keyword, while
    preferring fields that contain multiple keywords.
    """
    keywords = phrase_tokens(representative)

    if not keywords:
        return []

    ranked = []

    for field in fields:
        searchable = " ".join(
            str(value or "")
            for _, value in field_names(field)
        )

        field_tokens = phrase_tokens(searchable)
        overlap = keywords & field_tokens

        if not overlap:
            continue

        score = len(overlap) / len(keywords)

        # Require all keywords for short phrases, or at least two for
        # longer descriptive phrases.
        required_overlap = 1 if len(keywords) == 1 else min(2, len(keywords))

        if len(overlap) >= required_overlap:
            ranked.append((
                score,
                field,
                ",".join(sorted(overlap)),
            ))

    ranked.sort(key=lambda item: item[0], reverse=True)

    return ranked


def match_fields(fields, representatives, group_id, module_api_name):
    selected = {}
    ambiguous = []
    unmatched = []

    override_api_names = set(
        FIELD_GROUP_DEFINITIONS.get(
            (group_id, module_api_name),
            [],
        )
    )

    excluded_api_names = EXCLUDED_FIELD_GROUP_MEMBERS.get(
        (group_id, module_api_name),
        set(),
    )

    if override_api_names:
        live_api_names = {
            str(field.get("api_name", ""))
            for field in fields
        }

        missing_override_names = sorted(
            override_api_names - live_api_names
        )

        for field in fields:
            api_name = str(field.get("api_name", ""))

            if api_name in excluded_api_names:
                continue

            if api_name in override_api_names:
                selected[str(field.get("id"))] = (
                    field,
                    api_name,
                    1.0,
                    "exact_group_override",
                )

        if selected:
            # Missing override names are not fatal; they remain visible in
            # the source dictionary for review if the platform schema changes.
            return list(selected.values()), [], []

    for representative in representatives:
        representative_key = normalize(representative)
        exact = []

        for field in fields:
            for method, value in field_names(field):
                if value and normalize(value) == representative_key:
                    exact.append((field, method))
                    break

        if exact:
            for field, method in exact:
                selected[str(field.get("id"))] = (
                    field,
                    representative,
                    1.0,
                    f"exact_{method}",
                )
            continue

        ranked = sorted(
            (
                (fuzzy_score(field, representative), field)
                for field in fields
            ),
            key=lambda item: item[0],
            reverse=True,
        )

        strong = [
            item
            for item in ranked
            if item[0] >= FUZZY_THRESHOLD
        ]

        if strong:
            best_score = strong[0][0]
            plausible = [
                item
                for item in strong
                if best_score - item[0] <= AMBIGUITY_MARGIN
            ]

            if len(plausible) == 1:
                score, field = plausible[0]
                selected[str(field.get("id"))] = (
                    field,
                    representative,
                    round(score, 3),
                    "fuzzy_high_confidence",
                )
                continue

            ambiguous.append({
                "representative": representative,
                "score": round(best_score, 3),
                "candidates": "; ".join(
                    f"{field.get('api_name')} ({score:.3f})"
                    for score, field in plausible[:10]
                ),
            })
            continue

        grouped = keyword_group_matches(fields, representative)

        if grouped:
            for score, field, overlap in grouped:
                selected[str(field.get("id"))] = (
                    field,
                    representative,
                    round(score, 3),
                    f"keyword_group:{overlap}",
                )
            continue

        unmatched.append(representative)

    return list(selected.values()), ambiguous, unmatched


def desired_permission(rules, field, group_id, profile_name):
    api_name = str(field.get("api_name", ""))
    api_lower = api_name.lower()
    profile_key = normalize(profile_name)

    # SEC-01 FG-4 special rule:
    # Operations Manager receives RW on background-check status/date/
    # expiration/consent fields and RO on reference fields.
    if (
        group_id == "FG-4"
        and profile_key == normalize("Operations Manager")
    ):
        background_check_fields = {
            "Background_Check_Status",
            "Background_Check_Date",
            "Background_Check_Exiration",
            "Background_Check_Expiration",
            "Background_Check_Consent",
        }

        if api_name in background_check_fields:
            return "read_write"

        if api_lower.startswith("reference_"):
            return "read_only"

        return "hidden"

    # SEC-01 FG-2 special rule:
    # Operations Manager receives RO only for emergency/allergy fields.
    if (
        group_id == "FG-2"
        and profile_key == normalize("Operations Manager")
    ):
        if "allergy" in api_lower or "emergency" in api_lower:
            return "read_only"

        return "hidden"

    # SEC-01 FG-5 special rule:
    # Operations Manager receives RO only for photo-release fields.
    if (
        group_id == "FG-5"
        and profile_key == normalize("Operations Manager")
    ):
        if (
            ("photo" in api_lower and "release" in api_lower)
            or "photo_consent" in api_lower
            or "photo_non_consent" in api_lower
        ):
            return "read_only"

        return "hidden"

    if len(rules) == 1 and not rules[0][1]:
        return rules[0][0]

    searchable = normalize(
        " ".join(
            str(value or "")
            for _, value in field_names(field)
        )
    )

    for permission, keywords in rules:
        if keywords and any(
            normalize(word) in searchable
            for word in keywords
        ):
            return permission

    return "hidden"


def current_permission(field, profile_id):
    permissions = field.get("profiles")

    if permissions is None:
        return "unknown"

    for entry in permissions:
        if str(entry.get("id")) == str(profile_id):
            value = entry.get("permission_type")

            if value in {"read_write", "read_only", "hidden"}:
                return value

    return "hidden"


def blank_finding(run_time, policy, profile_name, status):
    return {
        "run_timestamp": run_time,
        "field_group": policy["group"],
        "group_description": policy["description"],
        "profile_name": profile_name,
        "profile_id": "",
        "module_label": "",
        "module_api_name": "",
        "field_label": "",
        "field_api_name": "",
        "field_id": "",
        "data_type": "",
        "custom_field": "",
        "matrix_permission": policy["matrix_value"],
        "current_permission": "",
        "required_permission": "",
        "required_permission_api": "",
        "match_source": "",
        "match_method": "",
        "match_score": "",
        "status": status,
        "recommended_action": "",
    }


def audit():
    if not METADATA_FILE.exists():
        raise FileNotFoundError(
            "platform_metadata.json not found. Run the metadata collection step first."
        )

    workbook_path = find_workbook()
    metadata = json.loads(
        METADATA_FILE.read_text(encoding="utf-8")
    )

    policies = load_policy(workbook_path)
    aliases = load_module_aliases(workbook_path)

    modules = metadata.get("modules", [])
    profiles = metadata.get("profiles", [])
    fields_by_module = metadata.get("fields_by_module", {})

    module_lookup = unique_lookup(
        modules,
        ["api_name", "module_name", "plural_label", "singular_label"],
    )

    profile_lookup = unique_lookup(
        profiles,
        ["name", "display_label"],
    )

    findings = []
    processed = set()
    run_time = datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )

    for policy in policies:
        for profile_name in policy["profiles"]:
            profile_matches = profile_lookup.get(
                normalize(profile_name),
                [],
            )

            if len(profile_matches) != 1:
                row = blank_finding(
                    run_time,
                    policy,
                    profile_name,
                    (
                        "PROFILE_NOT_FOUND"
                        if not profile_matches
                        else "PROFILE_MATCH_CONFLICT"
                    ),
                )
                row["recommended_action"] = (
                    "Verify the live platform profile name."
                )
                findings.append(row)
                continue

            profile = profile_matches[0]
            profile_id = str(profile.get("id"))

            live_profile_name = (
                profile.get("display_label")
                or profile.get("name")
                or profile_name
            )

            for matrix_module in policy["modules"]:
                module = resolve_module(
                    matrix_module,
                    aliases,
                    module_lookup,
                )

                if not module:
                    row = blank_finding(
                        run_time,
                        policy,
                        live_profile_name,
                        "MODULE_NOT_FOUND",
                    )
                    row.update({
                        "profile_id": profile_id,
                        "module_label": matrix_module,
                        "recommended_action": (
                            "Verify the workbook module label/API name."
                        ),
                    })
                    findings.append(row)
                    continue

                module_api = module.get("api_name")
                module_label = module.get("plural_label") or module_api
                fields = fields_by_module.get(module_api, [])

                if isinstance(fields, dict) and fields.get("error"):
                    continue

                matches, ambiguous, unmatched = match_fields(
                    fields,
                    policy["representatives"],
                    policy["group"],
                    module_api,
                )

                for item in ambiguous:
                    row = blank_finding(
                        run_time,
                        policy,
                        live_profile_name,
                        "AMBIGUOUS_MATCH",
                    )
                    row.update({
                        "profile_id": profile_id,
                        "module_label": module_label,
                        "module_api_name": module_api,
                        "match_source": item["representative"],
                        "match_method": "fuzzy_ambiguous",
                        "match_score": item["score"],
                        "recommended_action": (
                            "Review candidates: " + item["candidates"]
                        ),
                    })
                    findings.append(row)

                if unmatched and not matches:
                    row = blank_finding(
                        run_time,
                        policy,
                        live_profile_name,
                        "NO_FIELDS_MATCHED",
                    )
                    row.update({
                        "profile_id": profile_id,
                        "module_label": module_label,
                        "module_api_name": module_api,
                        "match_source": "; ".join(unmatched),
                        "recommended_action": (
                            "Review the representative text or add exact "
                            "field labels/API names."
                        ),
                    })
                    findings.append(row)

                for field, source, score, method in matches:
                    key = (
                        profile_id,
                        module_api,
                        str(field.get("id")),
                    )

                    if key in processed:
                        continue

                    processed.add(key)

                    required = desired_permission(
                        policy["rules"],
                        field,
                        policy["group"],
                        live_profile_name,
                    )

                    current = current_permission(
                        field,
                        profile_id,
                    )

                    if current == "unknown":
                        status = "UNABLE_TO_DETERMINE"
                        action = "Verify metadata permissions."
                    elif current == required:
                        status = "COMPLIANT"
                        action = "No change required."
                    else:
                        status = "CHANGE_REQUIRED"
                        action = (
                            f"Change from {permission_label(current)} "
                            f"to {permission_label(required)}."
                        )

                    row = blank_finding(
                        run_time,
                        policy,
                        live_profile_name,
                        status,
                    )

                    row.update({
                        "profile_id": profile_id,
                        "module_label": module_label,
                        "module_api_name": module_api,
                        "field_label": (
                            field.get("display_label")
                            or field.get("field_label", "")
                        ),
                        "field_api_name": field.get("api_name", ""),
                        "field_id": field.get("id", ""),
                        "data_type": field.get("data_type", ""),
                        "custom_field": field.get(
                            "custom_field",
                            False,
                        ),
                        "current_permission": permission_label(current),
                        "required_permission": permission_label(required),
                        "required_permission_api": required,
                        "match_source": source,
                        "match_method": method,
                        "match_score": score,
                        "recommended_action": action,
                    })

                    findings.append(row)

    return findings


def write_report(findings):
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    path = OUTPUT_DIR / (
        f"metadata_permission_report_{stamp}.csv"
    )

    columns = [
        "run_timestamp",
        "field_group",
        "group_description",
        "profile_name",
        "profile_id",
        "module_label",
        "module_api_name",
        "field_label",
        "field_api_name",
        "field_id",
        "data_type",
        "custom_field",
        "matrix_permission",
        "current_permission",
        "required_permission",
        "required_permission_api",
        "match_source",
        "match_method",
        "match_score",
        "status",
        "recommended_action",
    ]

    with path.open(
        "w",
        newline="",
        encoding="utf-8-sig",
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=columns,
        )
        writer.writeheader()
        writer.writerows(findings)

    return path


def main():
    try:
        findings = audit()
        path = write_report(findings)

        counts = {}

        for row in findings:
            status = row["status"]
            counts[status] = counts.get(status, 0) + 1

        print("\nAUDIT RESULTS")

        for status in sorted(counts):
            print(f"{status}: {counts[status]}")

        print(f"\nAudit report: {path.resolve()}")
        print("No platform changes were made.")

    except Exception as error:
        print(f"\nFAILED: {error}")
        sys.exit(1)


if __name__ == "__main__":
    main()
