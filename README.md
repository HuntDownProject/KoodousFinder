# KoodousFinder
A simple tool to allows users to search for and analyze android apps for potential security threats and vulnerabilities

[![Test and Build](https://github.com/HuntDownProject/KoodousFinder/actions/workflows/pipeline.yaml/badge.svg)](https://github.com/HuntDownProject/KoodousFinder/actions/workflows/pipeline.yaml)

# Account and API Key
Create a Koodous account and get your api key https://koodous.com/settings/developers

The api-key is asked on the first run and saved in the system keyring. On machines without a
keyring (servers, containers, CI) set the `KOODOUS_API_KEY` environment variable instead, it
always wins over the stored one.

To replace a stored api-key run `koodousfinder --reset-api-key`.

# Install

Python 3.10 or newer is required.

```
$ pip install git+https://github.com/HuntDownProject/KoodousFinder
```

# Arguments

|        Param        |          description                |
|----------------|-------------------------------|
| -h, --help     |`Show this help message and exit`           |
| -s, --search   |`Query using the Koodous search syntax (see the modifiers below)`|
| -p, --package-name  |`Package name of the APK to search for`            |
| -a, --app-name      |`Name of the app to search for`|
| --hash         |`sha256, sha1 or md5 of the APK to search for`|
| --rulesets NAME |`List the YARA rulesets whose name contains NAME`|
| --ruleset ID   |`Show a YARA ruleset and its rules`|
| -m, --matches  |`With --hash (a sha256), list the rulesets that matched the APK. With --ruleset, list the APKs it matched`|
| -l, --limit    |`Maximum number of results to fetch (default: 50)`|
| --stix      |`Output for Structured Threat Information Expression (STIX™) format`|
| --json      |`Output as JSON`|
| -w, --wide  |`Do not shorten anything and show more columns (company, date and tags)`|
| --no-color  |`Do not colorize the output`|
| --reset-api-key |`Remove the api-key stored in the system keyring and exit`|
| --version   |`Show the version and exit`|

# Examples

```
$ koodousfinder --search "app: Brata AND package: com.brata"
$ koodousfinder --search "package: com.google.android.videos AND trusted: true"
$ koodousfinder --package-name "com.metasploit"
$ koodousfinder --app-name "WhatsApp MOD" --limit 200 --wide
$ koodousfinder --hash e1d1f716097fc10f3f739d5e98d24d181c450ef2ddee799806530f04d699e8be --json
```

![koodousfinder searching for Brata malware samples](https://raw.githubusercontent.com/HuntDownProject/KoodousFinder/main/assets/demo.gif "sample search for Brata Malware")

The sha256 is shortened to keep one APK per line, `--wide` shows it whole. On terminals that
support links it opens the APK page on Koodous.

Each page of 50 results counts as one search, and the free Koodous plan allows 15 searches a
day (see the [usage limits](https://docs.koodous.com/quotas.html)).

# YARA rulesets

Find rulesets by name, read their rules and see what they matched:

```
$ koodousfinder --rulesets banker
$ koodousfinder --ruleset 20R5aGAR7ZOZXLjy
$ koodousfinder --ruleset 20R5aGAR7ZOZXLjy --matches --limit 20
```

Or go the other way, and see which rulesets matched an APK, that is, why it is detected:

```
$ koodousfinder --hash 8791faa57ca5661b732f5767968073ec1a9de625174fd749ea03a45a1aeac2b6 --matches
```

# STIX

Getting the output using `--stix`, running:

```
$ koodousfinder --package-name "com.ymwhatsapp" --stix
```

Will produce a output like:

```json
{
  "type": "bundle",
  "id": "bundle--d6f5709d-76ed-4f3f-a7cb-0bff0ad4adb5",
  "objects": [
    {
      "type": "file",
      "spec_version": "2.1",
      "id": "file--1bcdb4b2-c520-5d5e-a7d7-2615f6b14de3",
      "hashes": {
        "SHA-256": "e1d1f716097fc10f3f739d5e98d24d181c450ef2ddee799806530f04d699e8be",
        "SHA-1": "...",
        "MD5": "..."
      },
      "size": 57578320,
      "name": "WhatsApp => com.ymwhatsapp"
    },
    {
      "type": "indicator",
      "spec_version": "2.1",
      "id": "indicator--83abdc4a-aea3-4c16-ba34-0b45eb67417b",
      "created": "2023-06-21T01:57:24.294625Z",
      "modified": "2023-06-21T01:57:24.294625Z",
      "name": "WhatsApp => com.ymwhatsapp",
      "pattern": "[file:hashes.'SHA-256' = 'e1d1f716097fc10f3f739d5e98d24d181c450ef2ddee799806530f04d699e8be']",
      "pattern_type": "stix",
      "pattern_version": "2.1",
      "valid_from": "2023-06-21T01:57:24.294625Z",
      "external_references": [
        {
          "source_name": "koodous.com",
          "url": "https://developer.koodous.com/apks/e1d1f716097fc10f3f739d5e98d24d181c450ef2ddee799806530f04d699e8be/"
        }
      ]
    },
    {
      "type": "relationship",
      "spec_version": "2.1",
      "id": "relationship--76d6b634-ba0f-4378-ad69-14f93d8022e3",
      "created": "2023-06-21T01:57:24.310246Z",
      "modified": "2023-06-21T01:57:24.310246Z",
      "relationship_type": "based-on",
      "source_ref": "indicator--83abdc4a-aea3-4c16-ba34-0b45eb67417b",
      "target_ref": "file--1bcdb4b2-c520-5d5e-a7d7-2615f6b14de3"
    },
    {
      "type": "grouping",
      "spec_version": "2.1",
      "id": "grouping--2b73de17-1a0b-46bf-aca2-f910873f886c",
      "created": "2023-06-21T01:57:24.363709Z",
      "modified": "2023-06-21T01:57:24.363709Z",
      "name": "Hunting for com.ymwhatsapp",
      "context": "Koodous search used: com.ymwhatsapp",
      "object_refs": [
        "file--1bcdb4b2-c520-5d5e-a7d7-2615f6b14de3",
        "indicator--83abdc4a-aea3-4c16-ba34-0b45eb67417b",
        "relationship--76d6b634-ba0f-4378-ad69-14f93d8022e3"
      ]
    }
  ]
}
```

# Modifiers for advanced search

|Attribute           |Modifier                          |Description                         |
|----------------|-------------------------------|-----------------------------|
|Hash           |`hash:`            |Performs the search depending on the automatically inserted hash. The admitted hashes are sha1, sha256 and md5.|
|App name          |`app:`            |Searches for the specified app name. If it is a compound name, it can be searched enclosed in quotes, for example: app: "Whatsapp premium".          |
|Package name.          |`package:` |Searches the package name to see if it contains the indicated string, for example: package: com.whatsapp.|
|Name of the developer or company.          |`developer:` |Searches whether the company or developer field includes the indicated string, for example: developer: "WhatsApp Inc.".|
|Version          |`version:` |Searches whether the string of the app version matches the one specified, for example: version: 2.22.4.1.|
|Size          |`size:` |Size in bytes, accepts comparators, for example: size: < 2000 or size: >= 125125.|
|Tag          |`tag:` |Searches if the apk has the specified tag, for example: tag: playstore.|
|Date          |`date:` |Date of entry into the system, accepts comparators or a range, for example: date: [2021-03-25, 2021-03-26] or date: > 2021-03-25.|
|Detected          |`detected:` |Filters apks that have been marked as detected (malware), for example: detected: true.|
|Trusted          |`trusted:` |Filters for applications that have been marked as trusted, for example: trusted: true.|
|Rating          |`rating:` |Searches by community rating, accepts comparators, for example: rating: < 0.|
|Certificate         |`certificate:` |Searches the apps by their certificate. For example: cert: 60BBF1896747E313B240EE2A54679BB0CE4A5023 or certificate: 38A0F7D505FE18FEC64FBF343ECAAAF310DBD799.|

The operators `AND`, `OR`, `-` (NOT) and parentheses can be used to combine them.

More information: https://docs.koodous.com/apks.html. <br>

# Development

```
$ pip install poetry
$ poetry install
$ poetry run ruff check .
$ poetry run pytest
```

# TODO

* Discord Integration
