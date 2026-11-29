# Classified metadata acceptance audit

Status: **PASS**

## internal

- File: `internal.xlsx`
- Title: 'Quarterly audit summary'
- Core creator: 'Mallory'
- Core company: 'Internal Audit'
- Comment authors: ['Mallory']
- Custom properties: {'Handler': 'Mallory', 'Review state': 'Complete'}
- Comment A1: author='Mallory' text='Approved for customer sharing'
- Comment A2: author='Mallory' text='Internal reviewer note'

## customer

- File: `customer.xlsx`
- Title: 'Quarterly audit summary'
- Core creator: ''
- Core company: 'Internal Audit'
- Comment authors: ['Anonymous 1']
- Custom properties: {'Review state': 'Complete'}
- Comment A1: author='Anonymous 1' text='Approved for customer sharing'

## Checks

- PASS `internal_keeps_handler`
- PASS `internal_keeps_internal_comment`
- PASS `internal_author_named`
- PASS `customer_hides_handler`
- PASS `customer_keeps_public_property`
- PASS `customer_hides_internal_comment`
- PASS `customer_anonymizes_author`
- PASS `customer_keeps_public_company`
- PASS `customer_removes_creator`
- PASS `public_comment_matches`
