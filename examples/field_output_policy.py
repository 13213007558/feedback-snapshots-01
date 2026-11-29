###############################################################################
#
# An example of using a field output policy to export a summary column while
# keeping other customer fields local.
#
# SPDX-License-Identifier: BSD-2-Clause
#
# Copyright (c) 2013-2026, John McNamara, jmcnamara@cpan.org
#
import xlsxwriter

# Simulated backend records. Only the summary column is approved for export.
records = [
    {
        "summary": "Order 1001 - paid",
        "customer": "Ada Lovelace",
        "email": "ada@example.com",
    },
    {
        "summary": "Order 1002 - pending",
        "customer": "Grace Hopper",
        "email": "grace@example.com",
    },
    {
        "summary": "Order 1003 - refunded",
        "customer": "Alan Turing",
        "email": "alan@example.com",
    },
]

workbook = xlsxwriter.Workbook("field_output_policy.xlsx")

# Only allow column A ("summary") to be written. The other columns are used
# while building the records but are removed from the output package.
policy = xlsxwriter.FieldOutputPolicy(columns=["A"])
workbook.set_output_policy(policy)

worksheet = workbook.add_worksheet("Export")
worksheet.write_row(0, 0, ["Summary", "Customer", "Email"])

for row, record in enumerate(records, 1):
    worksheet.write_row(
        row,
        0,
        [record["summary"], record["customer"], record["email"]],
    )

worksheet.set_column("A:A", 32)

workbook.close()
