# Enhance identifier checks

This workflow checks the Trivy CLI's compilation inputs for identifier handling issues. Topic branch pushes and pull requests scan changes; merges and pushes to release or default branches also scan the complete product. Reports are available as Actions artifacts.

The PR summary publisher requires its workflow and Python files on the default branch because GitHub triggers `workflow_run` there. A topic branch push runs the checks without that setup. Manual dispatch also requires the workflow file on the default branch.

To run the unit tests locally, install the pinned requirements and run `python3 -m unittest discover -s script/identifier-checks/tests -v`.
