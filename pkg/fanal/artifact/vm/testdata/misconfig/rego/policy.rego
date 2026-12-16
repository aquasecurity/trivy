# METADATA
# custom:
#   id: TEST001
#   severity: LOW
#   input:
#     selector:
#     - type: dockerfile
package user.test001

import rego.v1

deny contains "Always fails"
