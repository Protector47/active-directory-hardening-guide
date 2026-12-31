# Contributing

Keep contributions limited to defensive administration, configuration review, monitoring, and recovery of Windows Server Active Directory.

## Changes to controls

Give new controls the next available ADH ID. Keep existing IDs stable when correcting a control.

Include implementation and read-only verification steps. Use Microsoft Learn, CIS, or ANSSI references and check that each link exists.

If you add or rename a control, update tools/adcheck/controls.json to keep the offline checker metadata consistent.

## Writing

Use short, direct sentences. Do not use em dashes or en dashes.

## Checks

~~~bash
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
python3 scripts/validate_catalog.py
~~~

Use synthetic data in fixtures and bug reports. Remove account names and other internal information from submitted snapshots.
