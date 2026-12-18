#!/bin/bash

# Fail CI when the audit change-type sanitizer path maps drift from fields.yml
# or convert_object_to_array / convert target fields.
set -euo pipefail

echo "--- [cato_networks] Check audit change-type maps"
python3 packages/cato_networks/_dev/scripts/check_change_type_maps.py
