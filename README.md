# Scrambler Pro

A CLI tool designed to anonymize XML or JSON data while strictly preserving key order, document structure, and string formatting. This tool uses "pattern mimicry" to ensure that IDs, URIs, and hashes retain their original "skeleton" (length and character types) for database and schema compatibility. Some of its main features are:

- **Strict Order Preservation**: Uses `OrderedDict` and a custom flattener to ensure keys never move.

- **Pattern Mimicry**: Replaces IDs (e.g., ADRB02) with strings of the exact same length and character type (e.g., JDGT91).

- **Sequence reuse**: Character sequences of letters and digits separated by other characters (e.g., an underscore) are reused across fields (e.g., values ADRB02 and ADRB02_ext will have the same mapping for the sequence ADRB02) .

- **URI/URL awareness**: Preserves protocols (`https://`, `urn:uuid:`) while scrambling the resource path.

- **Precision datetimes**: Detects and mimics ISO 8601 timestamps with varying precision (3-digit vs 6-digit milliseconds).

- **Target and whitelist keys**: Option to only transform explicitly targeted keys, leaving the rest of the file untouched.

- **Multi-Format Support**: The tool handles both XML and JSON. For XML, it preserves namespaces, attributes (prefixed with @), and text nodes (prefixed with #text) while maintaining the exact tag hierarchy and order.

The tool uses a "skeleton" replacement logic (Pattern Mimicry) to maintain data integrity for downstream systems. Some examples:

| Data Type	| Original Value	| Scrambled Value	| Logic | 
|---|--|--|--|
| ID-Like | AAKF_AMS_0034	| HJSW_PWQ_9921	| Preserves case and separators. Reuses sequences with letters and numbers. | 
| URI	| urn:uuid:550e8400	| urn:uuid:221j9311	| Preserves the scheme. | 
| URL	| https://site.com/v1	| https://site.com/q9	| Preserves protocol/domain by default (can be switched off). | 
| Datetime	| 1984-04-16T22:00Z	| 2015-11-02T09:14Z	| Preserves ISO structure. | 
| Filename	| report_v2.pdf	| status_p9.pdf	| Preserves the extension. Reuses sequences with letters and numbers. | 

## Installation
Clone the repository or save the script as scrambler.py.

Install the required dependency:

```bash
pip install -r requirements.txt
# or do 
pip install Faker
```

## Usage

### Basic Command

```bash
python scrambler.py input.json output.json --config config.json
```

The tool opens files with utf-8 and writes with ensure_ascii=False. This ensures that characters like © or non-English alphabets are preserved as-is.


```bash
usage: scrambler.py [-h] [-c CONFIG] [-f {json,xml}] [--log-file LOG_FILE] [--report REPORT] [-p {json-patch,diff}] [-s] input output

General-purpose JSON/XML scrambler with optional custom rules

positional arguments:
  input                 Input JSON
  output                Output JSON

options:
  -h, --help            show this help message and exit
  -c, --config CONFIG   Path to config.json
  -f, --format {json,xml}
                        Input and output format
  --log-file LOG_FILE   Optional path to save logs to a file
  --report REPORT       Optional path to write scrambler report
  -p, --patch {json-patch,diff}
                        Optional flag to generate patch or diff file
  -s, --scramble-filename
                        Optional flag to scramble the output filename in accordance with the values
```

### Generate a mapping report

You can generate a JSON report that summarizes all mapped values and the keys that were involved.

```bash
python scrambler.py input.json output.json --config config.json --report report.json
```

This generates a JSON file in the following format: 

```json

{
    "mappings": {
        ... for each value replacement
        "'<original value>' -> '<scrambled value>'": {
            "from": "<original value>",
            "to": "<scrambled value>",
            "motivation": ... how this value was scambled,
            "keys": [ ... keys that were mapped ]
        },
    },
    "skipped": [
        ... for each skipped value
        "<value>": {
            "value": "<value>",
            "motivation": ... reason why this value was skipped,
            "keys": [ ... keys that hold this value ]
        },
    ],
    "mapped_keys": ... number of mapped keys,
    "skipped_keys": ... number of skipped keys,
    "config": {
       ... config used
    },
}
```

### Generate a patch or diff file

You can generate a file in the diff format that can be used to patch the original file.

```bash
python scrambler.py input.json output.json --config config.json --patch diff
```

If you prefer a patch in `json-patch` format (only for json files), do

```bash
python scrambler.py input.json output.json --config config.json --patch json-patch
```

### Configuration

The configuration file (`config.json`) allows you to control the target/whitelist behavior and apply custom Faker providers to specific keys.
Only values that match a pattern in `target_keys` are scrambled unless it matches a pattern in the whitelist.

#### Config parameters

|   |   |
|---|---|
| `separator` | The separator to use for constructing paths during its internal flattening phase. By default, the tool uses a custom separator .__. to avoid collisions with standard periods found in filenames or URIs. |
| `preserve_authority` | Whether URL authorities should be preserved; Default: `false`. |
| `preserve_extension` | Whether file extensions in URLs should be preserved; Default: `true`. |
| `target_keys` | List of Regex patterns for keys to scramble. | 
| `whitelist` | Of the targeted keys, keys that match these Regex patterns are skipped. |
| `custom_rules` | Links a key pattern to a specific Faker Provider (e.g., ipv4, credit_card_number). |
| `reuse_sequences` | Reuses sequences split by separators (e.g., '_') across values; Default: `true`. |
| `preserve_numeric_sequences` | Preserve numeric sequences (e.g., '03') in values; Default: `false`. |

#### Example config.json

```json
{
    "target_keys": [
        "email_address$",
        "user_.*",
        "hash_value",
        "uri_path"
    ],
    "whitelist": [
        "version",
        "status_code"
    ],
    "custom_rules": [
        { "pattern": "ip_address$", "type": "ipv4" },
        { "pattern": "company_name$", "type": "company" }
    ],
    "preserve_authority": false,
    "reuse_sequences": false,
    "preserve_numeric_sequences": false
}
```

#### Targeting or whitelisting in XML

The library `xmltodict` represents attributes with an @ prefix (e.g., `<user id="123">` becomes `{"user": {"@id": "123"}}`).
Therefore, ensure your `target_keys` or `whitelist` in `config.json` account for the `@` symbol if you want to target attributes specifically.

- Text inside a tag with attributes is stored in a `#text` key. If you want to scramble the value of `<name type="nick">John</name>`, your path will end in `name.__.#text`.
- XML always has a single root tag. The scrambler will include this root tag as the first part of every path.

Example config: 

```json
{
    "reuse_sequences": true,
    "preserve_numeric_sequences": true,
    "target_keys": [
        "System.__.Session.__.@id",
        "System.__.Session.__.#text"
    ]
}
```

## Contributing

### Adding new scramblers

Scrambler Pro uses the decorator `@scrambler` to register a new scrambler function. 
The function must accept a string `value` and `**kwargs` dictionary as input parameters. 
It returns a tuple with the scrambled value and the motivation string for scrambling it.
The latter is used in the report to explain why this scrambler was activated for a particular value.
If the function cannot scramble the value, because it is not suitable, it should return a tuple `None, None`.

For example, the following scrambler turns values of length 3 into 'abc':

```python
@scrambler
def my_scrambler(val, **kwargs):
    if len(val) == 3:
        return 'abc', "3-digits to 'abc'"

    return None, None
```