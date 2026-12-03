# Ledger controls for AI agents

## Immutable journal entries
A general ledger is append-only. A posted journal entry is never edited or deleted; a mistake is corrected with a reversing entry that offsets the original and a new entry with the right amounts. The history of every balance can therefore be reconstructed from the entries alone.

## Segregation of duties
The identity that prepares a journal entry should not be the identity that approves or posts it. An AI agent can be allowed to draft entries and propose reconciliations while posting and payment approval remain separate permissions held by a human reviewer.

## Validation before posting
Before an entry is written, code checks that debits equal credits, that the accounting period is open, that every account exists and is active, and that the currency and entity are consistent. A model may suggest an entry, but deterministic validation decides whether it can be posted.

## Idempotent writes
Retries are unavoidable in distributed systems. Every write that has a financial effect carries an idempotency key, so a retried request is recognized and cannot post the same entry twice.
