-- Persist the requested scanner selection so it survives service restarts.
ALTER TABLE scan_executions ADD COLUMN scanners TEXT NOT NULL DEFAULT '';
