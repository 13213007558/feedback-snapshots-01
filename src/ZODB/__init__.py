##############################################################################
#
# Copyright (c) 2001, 2002 Zope Foundation and Contributors.
# All Rights Reserved.
#
# This software is subject to the provisions of the Zope Public License,
# Version 2.1 (ZPL).  A copy of the ZPL should accompany this distribution.
# THIS SOFTWARE IS PROVIDED "AS IS" AND ANY AND ALL EXPRESS OR IMPLIED
# WARRANTIES ARE DISCLAIMED, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
# WARRANTIES OF TITLE, MERCHANTABILITY, AGAINST INFRINGEMENT, AND FITNESS
# FOR A PARTICULAR PURPOSE
#
##############################################################################

import sys

from persistent import TimeStamp
from persistent import list
from persistent import mapping

# Backward compat for old imports.  These aliases must be registered before
# any submodule (e.g. ZODB.MappingStorage) does ``import ZODB.TimeStamp``.
sys.modules['ZODB.TimeStamp'] = sys.modules['persistent.TimeStamp']
sys.modules['ZODB.PersistentMapping'] = sys.modules['persistent.mapping']
sys.modules['ZODB.PersistentList'] = sys.modules['persistent.list']

from ZODB.DB import DB
from ZODB.DB import connection

# Layered-view crash recovery for read-only-base + writable-overlay
# (DemoStorage) investigations.  Re-exported for convenient access.
from ZODB.OverlayRecovery import RecoveryReport
from ZODB.OverlayRecovery import RecoveryView
from ZODB.OverlayRecovery import inspect_recovery
from ZODB.OverlayRecovery import open_recovery_view

del mapping, list, sys
