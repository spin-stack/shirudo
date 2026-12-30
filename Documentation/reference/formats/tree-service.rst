..
   SPDX-License-Identifier: BSD-2-Clause
   Copyright (c) 2026 Authors of shirudo

:page-type: Reference
:audience: Operators

Tree service messages
=====================

The JSON documents a target exchanges with a tree service: the query it
sends to learn which upatch tree it follows and the assignment it reads
back. :doc:`upatch-tree` describes the tree an assignment points at,
:doc:`/reference/configuration` the subscription that names a service,
:doc:`/concepts/upatch-trees` what a service decides and who learns
which tree a target follows, and :doc:`/operate/run/services` what a
service checks before it answers.

Transport
---------

``shirudo bpm tree sync`` sends one query on every run, to the URL its
subscription's endpoint gives:

.. list-table::
   :header-rows: 1
   :widths: 40 60

   * - Endpoint in ``upatch-tree.conf``
     - URL asked
   * - ``shirudo://<host>[:<port>][/<prefix>]``
     - ``https://<host>[:<port>][/<prefix>]/v1/tree``

.. list-table::
   :header-rows: 1
   :widths: 34 26 40

   * - Method and path
     - Body
     - Reply with status 200
   * - ``POST /v1/tree``
     - Query
     - Assignment

The service's certificate must chain to the authority ``ca_file`` of the
subscription names, or to one of the system's. The target reads at most
4 KiB of the reply. A reply with another status than 200, a longer one
and one that is no assignment fail the sync, under the phases
``assignment_fetch`` and ``assignment_parse`` of
:doc:`/reference/failure-categories`, and the target keeps the tree it
follows and what that tree loaded. A service that gives no answer within
30 seconds fails the sync the same way, under ``assignment_fetch``. The
target asks again at the next run of ``shirudo-bpm-tree-sync.timer``, a
minute after the start of the run that failed, and until then applies no
operation appended to its tree.

Names and values
----------------

.. list-table::
   :header-rows: 1
   :widths: 22 78

   * - Value
     - Form
   * - ``tree_id``
     - A package name (:doc:`bpm-formats`), 1 to 127 bytes: a letter or
       a digit, then letters, digits, ``.``, ``_`` and ``-``.
   * - ``endpoint``
     - ``oci://<host>[:<port>]/<repository>``, at most 511 bytes of
       printable ASCII without a space. No ``?``, ``#`` or ``@``. The
       repository has no ``..``, ``//`` or ``:`` and neither starts nor
       ends with ``/``.
   * - ``reference``
     - A tag or ``sha256:<digest>``, 1 to 127 bytes of printable ASCII
       without a space, ``/``, ``?``, ``#`` or ``..``.
   * - ``ak_name``
     - The name of a target's attestation key: ``000b`` and 64 lowercase
       hex digits.

Query
-----

.. code-block:: json

   {"schema": "shirudo.tree.query/1",
    "ak_name": "000b...",
    "tenant_token": "YWNtZS10ZW5hbnQtdG9rZW4tMDE"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.query/1``
   * - ``ak_name``
     - The name of the target's attestation key.
   * - ``tenant_token``
     - The token of the target's tenant, from the file
       ``tenant.token_file`` names: 22 to 256 characters of the token68
       alphabet of RFC 9110.

The target writes the members in this order, in at most 512 bytes, and
asks no service without a token: the sync then fails under
``assignment_identity``. The query proves no key: the target does not
show that it holds the key it names, and every config image of a tenant
holds the tenant's token.

Assignment
----------

.. code-block:: json

   {"schema": "shirudo.tree.assignment/1",
    "status": "assigned",
    "tree_id": "fleet-base",
    "endpoint": "oci://registry.example.com/shirudo/fleet-base",
    "reference": "stable"}

.. code-block:: json

   {"schema": "shirudo.tree.assignment/1",
    "status": "unassigned"}

.. list-table::
   :header-rows: 1
   :widths: 26 74

   * - Member
     - Value
   * - ``schema``
     - ``shirudo.tree.assignment/1``
   * - ``status``
     - ``assigned`` or ``unassigned``.
   * - ``tree_id``
     - With ``assigned`` only. The tree the node follows.
   * - ``endpoint``
     - With ``assigned`` only. The repository the tree is published in.
   * - ``reference``
     - With ``assigned`` only. The tag or digest to fetch.

An ``assigned`` answer names all three, and an ``unassigned`` one none
of them; the target refuses any other. An assignment is not signed. The
target fetches the publication at the reference, verifies it against the
signer set of its config and holds it to the tree ID and to the node it
is for, as it does a tree its config names, and leaves the tree it
follows for the one assigned only when that tree's publication lists its
own in ``accepts``. An ``unassigned`` answer ends the sync with exit
status 0 and a report whose ``assigned`` is false, and the target stays
on its tree with what that tree loaded.

:src:`testing/helper/tree-mock.py` is a service for tests that answers
with one assignment, or keeps a query without an answer.
