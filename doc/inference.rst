.. _inference:

Inference Introduction
======================

What/where is 'inference' ?
---------------------------


The inference is a mechanism through which *astroid* tries to interpret
statically your Python code.

How does it work ?
------------------

The magic is handled by :meth:`~astroid.nodes.NodeNG.infer` method.
*astroid* usually provides inference support for various Python primitives,
such as protocols and statements, but it can also be enriched
via `inference transforms`.

In both cases the :meth:`~astroid.nodes.NodeNG.infer` must return a *generator* which iterates
through the various *values* the node could take.

In some case the value yielded will not be a node found in the AST of the node
but an instance of a special inference class such as :obj:`~astroid.Uninferable`,
or :class:`~astroid.Instance`.

Namely, the special singleton :obj:`~astroid.Uninferable` is yielded when the inference reaches
a point where it can't follow the code and is so unable to guess a value; and
instances of the :class:`~astroid.Instance` class are yielded when the current node is
inferred to be an instance of some known class.


Crash course into astroid's inference
--------------------------------------

Let's see some examples on how the inference might work in ``astroid``.

First we'll need to do a detour through some of the ``astroid``'s APIs.

``astroid`` offers a relatively similar API to the builtin ``ast`` module,
that is, you can do ``astroid.parse(string)`` to get an AST out of the given
string::

    >>> tree = astroid.parse('a + b')
    >>> tree
    >>> <Module l.0 at 0x...>

    >>> print(tree.repr_tree())
    Module(
       name='',
       doc=None,
       file='<?>',
       path=['<?>'],
       package=False,
       pure_python=True,
       future_imports=set(),
       body=[Expr(value=BinOp(
                op='+',
                left=Name(name='a'),
                right=Name(name='b')))])


The :meth:`~astroid.nodes.NodeNG.repr_tree` is super useful to inspect how a tree actually looks.
Most of the time you can access the same fields as those represented
in the output of :meth:`~astroid.nodes.NodeNG.repr_tree` so you can do ``tree.body[0].value.left``
to get the left hand side operand of the addition operation.

Another useful function that you can use is :func:`astroid.extract_node`,
which given a string, tries to extract one or more nodes from the given string::

   >>> node = astroid.extract_node('''
   ... a = 1
   ... b = 2
   ... c
   ... ''')

In that example, the node that is going to be returned is the last node
from the tree, so it will be the ``Name(c)`` node.
You can also use :func:`astroid.extract_node` to extract multiple nodes::

   >>> nodes = astroid.extract_node('''
   ... a = 1 #@
   ... b = 2 #@
   ... c
   ... ''')

You can use ``#@`` comment to annotate the lines for which you want the
corresponding nodes to be extracted. In that example, what we're going to
extract is two ``Expr`` nodes, which is in astroid's parlance, two statements,
but you can access their underlying ``Assign`` nodes using the ``.value`` attribute.

Now let's see how can we use ``astroid`` to infer what's going on with your code.

The main method that you can use is :meth:`~astroid.nodes.NodeNG.infer`. It returns a generator
with all the potential values that ``astroid`` can extract for a piece of code::

    >>> name_node = astroid.extract_node('''
    ... a = 1
    ... b = 2
    ... c = a + b
    ... c
    ... ''')
    >>> inferred = next(name_node.infer())
    >>> inferred
    <Const.int l.None at 0x...>
    >>> inferred.value
    3

From this example you can see that ``astroid`` is capable of *inferring* what ``c``
might hold, which is a constant value with the number 3.


Bounded inference requests
--------------------------

Some callers must not let a single attribute take unbounded time.  An
:class:`~astroid.context.InferenceBudget` declares how much work the
outermost request may do, and :class:`~astroid.context.InferenceContext`
carries that budget through every clone created while serving it::

    >>> from astroid.context import InferenceContext, InferenceBudget
    >>> context = InferenceContext(budget=InferenceBudget(1000))
    >>> report = node.infer_report(context)
    >>> report.outcome
    <InferenceOutcome.PROVEN: 'proven'>

:meth:`~astroid.nodes.NodeNG.infer_report` returns an
:class:`~astroid.context.InferenceReport` instead of raising.  Its ``outcome``
distinguishes three cases:

``InferenceOutcome.PROVEN``
    At least one concrete result was produced and the request did not run out
    of budget.

``InferenceOutcome.BUDGET_EXHAUSTED``
    The work allowance was spent.  Any concrete results seen before that point
    are still available on the report, but they are not evidence of a complete
    answer, and they are not cached.

``InferenceOutcome.UNINFERABLE``
    Inference finished without proving any concrete value: it either failed
    or only reached unknown branches.

Work is charged by a single rule that does not depend on the order in which
branches are visited:

* entering an inference call costs one unit for the cache probe;
* every inferred result costs one unit, whether it was computed or read from
  the global inference cache;
* a completed cache hit therefore costs ``1 + number of cached results``.

A fresh request gets a fresh budget, so a later, independent inference never
inherits work already spent by an earlier one.  Reading a cached result is
still charged: reuse saves the computation, not the accounting.

Attach an :class:`~astroid.context.InferenceRecorder` to the context to see
which nodes and branches were actually entered::

    >>> from astroid.context import InferenceRecorder
    >>> recorder = InferenceRecorder()
    >>> report = node.infer_report(
    ...     InferenceContext(budget=InferenceBudget(1000), recorder=recorder)
    ... )
    >>> {event.kind for event in recorder}
    {'enter', 'cache-miss', 'cache-hit'}

The recorder marks ``cache-miss`` and ``cache-hit`` for registered nodes,
``path-blocked`` when the recursion guard stops a repeat, and
``budget-exhausted`` when the allowance is spent.  It is passive: recording
never changes which branch is taken.
