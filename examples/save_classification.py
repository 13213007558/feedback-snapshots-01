##############################################################################
#
# An example of saving the same workbook for internal and customer audiences.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2013-2026, John McNamara, jmcnamara@cpan.org
#
import xlsxwriter

workbook = xlsxwriter.Workbook()

workbook.set_properties(
    {
        "title": "Quarterly audit summary",
        "author": "Mallory",
        "company": "Internal Audit",
    }
)
workbook.set_custom_property("Handler", "Mallory")
workbook.set_custom_property("Review state", "Complete", classification="public")

worksheet = workbook.add_worksheet()
worksheet.write("A1", "Public audit summary")
worksheet.write_comment(
    "A1", "Approved for customer sharing", {"author": "Mallory"}
)
worksheet.write_comment(
    "A2",
    "Internal reviewer note",
    {"author": "Mallory", "classification": "internal"},
)

# The internal copy keeps the handler and the internal comment.
workbook.save("audit_internal.xlsx", "internal")

# The customer copy omits internal comments and custom properties, and
# replaces the internal author with an anonymous label.
workbook.save("audit_customer.xlsx", "customer")

workbook.close()
