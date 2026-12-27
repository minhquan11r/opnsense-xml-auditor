"""Module execution entrypoint for ``python -m opnsense_xml_auditor``."""

from opnsense_xml_auditor.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
