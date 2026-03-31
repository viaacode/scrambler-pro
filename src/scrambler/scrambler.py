import json
import argparse
import os
import pathlib
import random
import re
import logging
from collections import OrderedDict
from faker import Faker
from pyjsonpatch import generate_patch
import difflib
import xmltodict

logging.basicConfig(level=logging.INFO, format="%(asctime)s - %(message)s")
logger = logging.getLogger(__name__)
fake = Faker()

all_scramblers = []
global_cache = {}


def scrambler(f):
    all_scramblers.append(f)
    return f

@scrambler
def premis_xml_scrambler(val, **kwargs):
    if str(val).startswith("<premis"):
        # Parse XML
        xml_data = xmltodict.parse(val, process_namespaces=False)
        output, report = scramble(
            xml_data,
            {
                "target_keys": ["premis:premis.__.premis:event*"],
                "preserve_numeric_sequences": kwargs.get(
                    "preserve_numeric_sequences", True
                ),
                "reuse_sequences": kwargs.get("reuse_sequences", True),
                "preserve_authorities": kwargs.get("preserve_authority", False),
                "whitelist": [
                    "IdentifierType*",
                    "@version*",
                    "@xmlns*",
                    "eventOutcome*",
                    "eventType*",
                ],
            },
        )
        # Escape XML
        return xmltodict.unparse(output, full_document=False), "PREMIS XML"

    return None, None

@scrambler
def config_rule_scrambler(val, **kwargs):
    # Priority 1: Custom Rule from Config
    forced_type = kwargs.get("forced_type")
    if forced_type and hasattr(fake, forced_type):
        return getattr(fake, forced_type)(), "Custom Rule"
    return None, None


@scrambler
def primitive_scrambler(val, **kwargs):
    if isinstance(val, bool):
        return random.choice([True, False]), "Primitive: Boolean"

    if isinstance(val, (int, float)):
        return (
            random.randint(10, 99)
            if isinstance(val, int)
            else round(random.uniform(10, 99), 2)
        ), "Primitive: Integer/Float"
    if not isinstance(val, str):
        return val, "Primitive: non-string"
    return None, None


# Priority 2: Pattern Matching (Paths, Timecodes, Hashes)
@scrambler
def datetime_scrambler(val, **kwargs):
    # 1. High-Precision Datetime Handling
    # ISO 8601 with microseconds: 1984-04-16T22:00:00.000000Z
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z$", val):
        dt = fake.date_time_this_century()
        # %f provides 6 digits by default in Python
        return dt.strftime(
            "%Y-%m-%dT%H:%M:%S.%f"
        ) + "Z", "DateTime: ISO 8601 with microseconds"

    # ISO 8601 with milliseconds: 2023-10-27T10:30:00.000Z
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$", val):
        dt = fake.date_time_this_century()
        return dt.strftime(
            "%Y-%m-%dT%H:%M:%S"
        ) + f".{random.randint(100, 999):03}Z", "DateTime: ISO 8601 with milliseconds"

    # ISO 8601 standard: 2023-10-27T10:30:00Z
    if re.match(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$", val):
        return fake.date_time_this_century().strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        ), "DateTime: ISO 8601 standard"

    # Simple Date: 2023-10-27
    if re.match(r"^\d{4}-\d{2}-\d{2}$", val):
        return fake.date_between(
            start_date="-10y", end_date="today"
        ).isoformat(), "DateTime: Simple Date"

    # Broad Datetime Detection (including cases without milliseconds)
    # Matches: 2017-11-07T11:11:11 or 2017-11-07T11:11:11.000Z
    dt_match = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(\.\d+)?(Z)?$", val)
    if dt_match:
        base_time = fake.date_time_this_century().strftime("%Y-%m-%dT%H:%M:%S")
        fraction = dt_match.group(2) if dt_match.group(2) else ""
        zulu = dt_match.group(3) if dt_match.group(3) else ""

        if fraction:
            precision = len(fraction) - 1  # remove the dot
            fraction = "." + str(random.randint(0, 10**precision - 1)).zfill(precision)
        return f"{base_time}{fraction}{zulu}", "DateTime: Broad Datetime"

    return None, None


# 3. Timecodes
@scrambler
def timecode_scrambler(val, **kwargs):
    if re.match(r"^\d{2}:\d{2}:\d{2}\.\d{3}$", val):  # Timecode ms
        return (
            f"{random.randint(0, 23):02}:{random.randint(0, 59):02}:{random.randint(0, 59):02}.{random.randint(100, 999):03}",
            "Timecode: milliseconds",
        )
    if re.match(r"^\d{2}:\d{2}:\d{2}[:;]\d{2}$", val):  # SMPTE Timecode
        return (
            f"{random.randint(0, 23):02}:{random.randint(0, 59):02}:{random.randint(0, 59):02}:{random.randint(0, 29):02}",
            "Timecode: SMPTE",
        )
    return None, None


# 1. URI Detection (scheme:identifier)
@scrambler
def uri_scrambler(val, **kwargs):
    preserve_authority = kwargs.get("preserve_authority", False)
    preserve_extension = kwargs.get("preserve_extension", True)

    uri_match = re.match(r"^([a-zA-Z0-9+.-]+):(//[^/]+|)(.*)$", val)
    if uri_match:
        scheme = uri_match.group(1)
        authority = uri_match.group(2)  # e.g., //example.com or empty
        path_etc = uri_match.group(3)  # e.g., /index.html or isbn:0451...

        # Exclude common mailto/tel if you want Faker to handle them specifically
        if scheme.lower() in ["mailto", "tel"]:
            return (
                fake.email(),
                "URI: Email" if scheme.lower() == "mailto" else fake.phone_number(),
                "URI: Phone Number",
            )

        # Build the replacement
        # use path_scrambler to preserve a.o. the extension
        path, m = path_scrambler(path_etc, **kwargs)
        # default to mimicry if path_scrambler could not find path or the extension should not be preserved
        if path is None or not preserve_extension:
            path, m = (mimic_value(path_etc), "mimicry")

        # 1. Preserve the scheme (and authority if it's a URL and preserve_authority is True)
        # 2. Mimic the path/identifier/query to preserve total length
        if authority:
            # It's a URL-style URI
            return (
                f"{scheme}:{authority}{path}"
                if preserve_authority
                else f"{scheme}:{mimic_value(authority)}{path}"
            ), f"URI: URL - {m}"
        else:
            # It's a URN/Identifier-style URI
            return f"{scheme}:{path}", f"URI: URN/Identifier-style - {m}"

    return None, None


@scrambler
def path_scrambler(val, **kwargs):
    reuse_sequences = kwargs.get("reuse_sequences", True)
    preserve_numeric_sequences = kwargs.get("preserve_numeric_sequences", False)
    # Detects if string ends in an extension like .jpg, .json, .tar.gz
    # and handles paths with forward slashes
    if re.search(r"\.[a-zA-Z0-9]{2,4}$", val):
        parts = val.split("/")
        filename = parts[-1]
        name_only, ext = (
            os.path.splitext(filename) if "." in filename else (filename, "")
        )

        # Mimic the filename pattern to preserve length and style
        new_filename = (
            mimic_value(
                name_only,
                reuse_sequences=reuse_sequences,
                preserve_numeric_sequences=preserve_numeric_sequences,
                cache=global_cache,
            )
            + ext
        )
        if len(parts) == 1:
            return new_filename, "File: name"

        new_dir = "/".join(fake.words(nb=2))
        return (
            f"/{new_dir}/{new_filename}"
            if val.startswith("/")
            else f"{new_dir}/{new_filename}"
        ), "File: path"

    return None, None


# 5. Hashes & IDs
@scrambler
def hash_scrambler(val, **kwargs):
    reuse_sequences = kwargs.get("reuse_sequences", True)
    # UUID
    if re.match(
        r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", val, re.I
    ):
        return fake.uuid4(), "Hash: UUID"

    # MD5
    if re.match(r"^[a-fA-F0-9]{32}$", val):  # MD5
        return "".join(random.choices("abcdef0123456789", k=32)), "Hash: MD5"

    # 3. ID-Like & Hash Detection (The Mimicry Engine)
    # This covers AKFB02, AAKF_AMS_000342, OR-154dn75, and long hashes
    # We trigger this if the string is alphanumeric with separators and no spaces
    if re.match(r"^[a-zA-Z0-9_\-]{4,128}$", val) and not val.isdigit():
        return mimic_value(
            val, reuse_sequences=reuse_sequences, cache=global_cache
        ), "Hash: ID-like"
    return None, None


# 4. Fallback (General Text) with Length Preservation
@scrambler
def string_scrambler(val, **kwargs):
    if "@" in val and "." in val:
        return fake.email(), "String: email"

    # For generic words/names, try to match length if possible
    words = val.split()
    if len(words) > 1:
        replacement = fake.name() if len(words) < 4 else fake.sentence()
        # Simple truncate/pad to mimic length roughly if desired
        return (
            (replacement[: len(val) - 1] + replacement[-1])
            if len(replacement) > len(val)
            else replacement
        ), "String: generic"

    # Default to mimicry for single-word IDs
    return mimic_value(val), "String: Default mimicry"


def flatten_ordered(data, parent_key="", sep=".__."):
    items = []
    if isinstance(data, (dict, OrderedDict)):
        for k, v in data.items():
            new_key = f"{parent_key}{sep}{k}" if parent_key else k
            if isinstance(v, (dict, OrderedDict, list)) and v:
                items.extend(flatten_ordered(v, new_key, sep=sep).items())
            else:
                items.append((new_key, v))
    elif isinstance(data, list):
        for i, v in enumerate(data):
            new_key = f"{parent_key}{sep}{i}"
            if isinstance(v, (dict, OrderedDict, list)) and v:
                items.extend(flatten_ordered(v, new_key, sep=sep).items())
            else:
                items.append((new_key, v))
    else:
        items.append((parent_key, data))
    return OrderedDict(items)


def mimic_pattern(val):
    """Analyzes a string and generates a new one with the same skeleton."""
    result = []
    for char in val:
        if char.isdigit():
            result.append(random.choice("0123456789"))
        elif char.isupper():
            result.append(random.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ"))
        elif char.islower():
            result.append(random.choice("abcdefghijklmnopqrstuvwxyz"))
        else:
            result.append(char)  # Preserve separators like -, _, :, etc.
    return "".join(result)


def mimic_value(
    val, reuse_sequences=True, preserve_numeric_sequences=False, cache=None
):
    """
    Analyzes a string and generates a new one with the same skeleton.

    Args:
        reuse_sequences (bool): If True, identical substrings (e.g., 'AAKF')
                                within a single string are replaced identically.
        preserve_numeric_sequences (bool): If True, tokens consisting only
                                         of digits (e.g., '02') are left as-is.
    """
    # Fallback to local if no global cache provided
    sequence_cache = cache if cache is not None else {}

    if not reuse_sequences and not preserve_numeric_sequences:
        return mimic_pattern(val)

    # Token-aware replacement logic
    # Split by any non-alphanumeric character (separators)
    tokens = re.split(r"([^a-zA-Z0-9])", val)
    final_tokens = []

    for token in tokens:
        if not token:
            continue

        # 1. Handle Separators (preserve them)
        if len(token) == 1 and not token.isalnum():
            final_tokens.append(token)
            continue

        # 2. Handle Numeric Sequences (if preservation is enabled)
        if preserve_numeric_sequences and token.isdigit():
            final_tokens.append(token)
            continue

        # 3. Handle Sequence Reuse
        if reuse_sequences and token in sequence_cache:
            final_tokens.append(sequence_cache[token])
            continue

        # 4. Generate Mimicry
        new_val = mimic_pattern(token)

        if reuse_sequences:
            sequence_cache[token] = new_val
        final_tokens.append(new_val)

    return "".join(final_tokens)


def get_smart_replacement(val, **kwargs):
    if val is None:
        return None, None

    for scrambler in all_scramblers:
        result, motivation = scrambler(val, **kwargs)
        if result is not None:
            return result, motivation


def unflatten_ordered(flat_data, sep=".__."):
    result = OrderedDict()
    for composite_key, value in flat_data.items():
        parts = composite_key.split(sep)
        d = result
        for i, part in enumerate(parts[:-1]):
            if part not in d:
                d[part] = OrderedDict()
            d = d[part]
        d[parts[-1]] = value
    return repair_arrays(result)


def repair_arrays(data):
    if isinstance(data, (dict, OrderedDict)):
        for k, v in data.items():
            data[k] = repair_arrays(v)
        if data and all(str(k).isdigit() for k in data.keys()):
            indices = sorted([int(k) for k in data.keys()])
            if indices == list(range(len(indices))):
                return [data[str(i)] for i in indices]
    return data


def check_transform(path, targets, whitelist):
    # check targets if it should be transformed
    should_transform = any(re.search(t, str(path)) for t in targets)

    # check whitelist whether this should be overruled

    # Initialize reason as None
    whitelist_match = None

    if should_transform:
        # Use next() with a default of None to find the first matching pattern
        whitelist_match = next((w for w in whitelist if re.search(w, str(path))), None)

        if whitelist_match:
            should_transform = False
            return False, f"Whitelisted by '{whitelist_match}'."

        return True, None

    return False, "Not matched by targets."


def generate_diff(original, final, filename, xml=False):
    original_str = (
        json.dumps(original, indent=4, ensure_ascii=False)
        if not xml
        else xmltodict.unparse(original, pretty=True, full_document=True)
    )
    modified_str = (
        json.dumps(final, indent=4, ensure_ascii=False)
        if not xml
        else xmltodict.unparse(final, pretty=True, full_document=True)
    )

    # Split strings into lines (keeping the line endings for accuracy)
    original_lines = original_str.splitlines(keepends=True)
    modified_lines = modified_str.splitlines(keepends=True)

    # Generate the diff
    diff = difflib.unified_diff(
        original_lines, modified_lines, fromfile=f"a/{filename}", tofile=f"b/{filename}"
    )

    return "".join(diff)


def scramble(input, config):
    # Parameters from config
    targets = config.get("target_keys", [])
    whitelist = config.get("whitelist", [])
    custom_rules = config.get("custom_rules", [])
    sep = config.get("separator", ".__.")
    preserve_authority = config.get("preserve_authority", False)
    reuse_sequences = config.get("reuse_sequences", True)
    preserve_numeric_sequences = config.get("preserve_numeric_sequences", True)

    flat = flatten_ordered(input, sep=sep)
    val_mapping = {}  # Key: (str_val, type, forced_type)
    obscured_flat = OrderedDict()

    report = {
        "mappings": {},
        "skipped": {},
        "mapped_keys": 0,
        "skipped_keys": 0,
        "config": config,
    }

    for path, value in flat.items():
        # Find if any custom rule applies to this specific path
        forced_type = None
        for rule in custom_rules:
            if re.search(rule["pattern"], str(path)):
                forced_type = rule["type"]
                break

        # Determine if we should transform this path
        should_transform, skip_reason = check_transform(path, targets, whitelist)

        if not should_transform:
            obscured_flat[path] = value

            # Update report
            report["skipped_keys"] += 1
            key = json.dumps(value)
            if key not in report["skipped"]:
                report["skipped"][key] = {
                    "value": value,
                    "motivation": skip_reason,
                    "keys": [],
                }

            report["skipped"][key]["keys"].append(path)
            continue

        # Map based on value + type + custom forced type to keep same values identical
        h_key = (str(value), type(value), forced_type)
        if h_key not in val_mapping:
            val_mapping[h_key] = get_smart_replacement(
                value,
                forced_type=forced_type,
                preserve_authority=preserve_authority,
                reuse_sequences=reuse_sequences,
                preserve_numeric_sequences=preserve_numeric_sequences,
            )

        mapped_value, motivation = val_mapping[h_key]
        obscured_flat[path] = mapped_value

        # Log the mapping for auditing/debugging
        if value != mapped_value:
            report_key = f"'{value}' -> '{mapped_value}'"
            logger.info(f"Mapped '{path}': {report_key}")

            # Update report
            report["mapped_keys"] += 1
            if report_key not in report["mappings"]:
                report["mappings"][report_key] = {
                    "from": value,
                    "to": mapped_value,
                    "motivation": motivation,
                    "keys": [],
                }

            report["mappings"][report_key]["keys"].append(path)
        else:
            # Update report
            report["skipped_keys"] += 1
            key = json.dumps(value)
            if key not in report["skipped"]:
                report["skipped"][key] = {
                    "value": value,
                    "motivation": "Unchanged value",
                    "keys": [],
                }

            report["skipped"][key]["keys"].append(path)

    # Reconstruct the JSON file
    return unflatten_ordered(obscured_flat, sep=sep), report


def main():
    parser = argparse.ArgumentParser(
        description="General-purpose JSON/XML scrambler with optional custom rules"
    )
    parser.add_argument("input", help="Input JSON")
    parser.add_argument("output", help="Output JSON")
    parser.add_argument("-c", "--config", help="Path to config.json")
    parser.add_argument(
        "-f", "--format", help="Input and output format", choices=["json", "xml"]
    )
    parser.add_argument("-l", "--log-file", help="Optional path to save logs to a file")
    parser.add_argument("-r", "--report", help="Optional path to write scrambler report")
    parser.add_argument(
        "-p", "--patch",
        help="Optional flag to generate patch or diff file",
        choices=["json-patch", "diff"],
    )
    parser.add_argument(
        "-s", "--scramble-filename",
        help="Optional flag to scramble the output filename in accordance with the values",
        action='store_true'
    )
    args = parser.parse_args()

    # If a log file is provided, add a file handler
    if args.log_file:
        file_handler = logging.FileHandler(args.log_file)
        file_handler.setFormatter(logging.Formatter("%(asctime)s - %(message)s"))
        logger.addHandler(file_handler)

    try:
        config = {"whitelist": [], "target_keys": [], "custom_rules": []}

        if args.config:
            with open(args.config, "r") as f:
                config.update(json.load(f))

        # Determine file type based on extension
        is_xml = (args.format and args.format == "xml") or args.input.lower().endswith(
            ".xml"
        )

        with open(args.input, "r") as f:
            if is_xml:
                # xmltodict uses OrderedDict by default, preserving XML order
                original_data = xmltodict.parse(f.read(), process_namespaces=False)
            else:
                original_data = json.load(f, object_pairs_hook=OrderedDict)

        final_data, report = scramble(original_data, config=config)

        # Determing output path
        output_path = pathlib.Path(args.output)

        # write the output
        if is_xml or args.patch == "diff":
            output_file = output_path.with_suffix(".diff")
            with open(output_file, "w", encoding="utf-8") as f:
                output = generate_diff(original_data, final_data, args.input, is_xml)
                f.write(output)
                print(f"Diff saved to {output_file}")
        elif args.patch == "json-patch":
            output_file = output_path.with_suffix(".json-patch")
            with open(output_file, "w", encoding="utf-8") as f:
                output = generate_patch(original_data, final_data)
                json.dump(output, f, indent=4, ensure_ascii=False)
                print(f"Patch saved to {output_file}")

        # Do we scramble the output filename?
        if args.scramble_filename:
            new_filename, m = path_scrambler(output_path.name)
            output_path = output_path.with_name(new_filename)

        # Write the report
        if args.report:
            report["input_path"] = args.input
            report["ouput_path"] = str(output_path)
            with open(args.report, "w", encoding="utf-8") as f:
                json.dump(report, f, indent=4, ensure_ascii=False)
            print(f"Report saved to {args.report}")

        with open(output_path, "w", encoding="utf-8") as f:
            if is_xml:
                # Convert back to XML string.
                # 'pretty=True' maintains the readable format.
                xmltodict.unparse(final_data, pretty=True, full_document=True, output=f)
            else:
                json.dump(final_data, f, indent=4, ensure_ascii=False)

        print(f"✅ Finished. File saved to {output_path}")

    except Exception as e:
        logger.error(f"❌ Error with {args.input}: {e}", exc_info=True)


if __name__ == "__main__":
    main()
