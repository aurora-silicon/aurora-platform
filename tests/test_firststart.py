# SPDX-License-Identifier: MIT
"""Include the offline loader and trial tests in normal platform CI."""

from tools.firststart import (
    test_audit, test_chain, test_deadman, test_delivery, test_direct, test_execution, test_lab, test_lab_stage,
    test_marker, test_menu, test_prestart, test_report, test_stage2, test_trial, test_uboot,
)


def load_tests(loader, suite, pattern):
    for module in (test_audit, test_chain, test_deadman, test_delivery, test_direct, test_execution, test_lab,
                   test_lab_stage, test_marker, test_menu, test_prestart, test_report, test_stage2, test_trial, test_uboot):
        suite.addTests(loader.loadTestsFromModule(module))
    return suite
