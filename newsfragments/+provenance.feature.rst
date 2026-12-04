Add an opt-in provenance interface (``trace_resources``, ``ResourceProvenance``,
``Receipt``) that reports which distribution fragment actually backs each
entry of a merged namespace package, and whether an entry was merely listed
or has been opened for reading. Default resource loading is unchanged.
