-- Demo Data Seed Script for CodeFactory
-- Minimal dataset: 3 fictional repositories, 15 synthetic security findings
-- All records clearly marked as demo/synthetic data
-- Idempotent: safe to run multiple times

\set ON_ERROR_STOP on

BEGIN;

-- Clean up existing demo data
DELETE FROM audit_events WHERE repository_id IN (SELECT id FROM repositories WHERE url LIKE 'https://github.com/demo-org/%');
DELETE FROM findings WHERE repository_id IN (SELECT id FROM repositories WHERE url LIKE 'https://github.com/demo-org/%');
DELETE FROM scan_executions WHERE repository_id IN (SELECT id FROM repositories WHERE url LIKE 'https://github.com/demo-org/%');
DELETE FROM repositories WHERE url LIKE 'https://github.com/demo-org/%';

-- Insert 3 demo repositories
INSERT INTO repositories (url, owner, name, authorized, default_branch, is_public, status)
VALUES
  ('https://github.com/demo-org/api-service', 'demo-org', 'api-service', true, 'main', true, 'active'),
  ('https://github.com/demo-org/web-app', 'demo-org', 'web-app', true, 'main', true, 'active'),
  ('https://github.com/demo-org/infra-config', 'demo-org', 'infra-config', true, 'main', true, 'active');

-- Insert 5 scan executions (multiple scans per repo)
INSERT INTO scan_executions (repository_id, scan_type, triggered_by, started_at, completed_at, status, findings_count)
SELECT id, 'full', 'manual', NOW() - INTERVAL '2 hours', NOW() - INTERVAL '2 hours' + INTERVAL '5 minutes', 'completed', 5
FROM repositories WHERE url LIKE '%api-service';

INSERT INTO scan_executions (repository_id, scan_type, triggered_by, started_at, completed_at, status, findings_count)
SELECT id, 'incremental', 'manual', NOW() - INTERVAL '1 day', NOW() - INTERVAL '1 day' + INTERVAL '3 minutes', 'completed', 4
FROM repositories WHERE url LIKE '%api-service';

INSERT INTO scan_executions (repository_id, scan_type, triggered_by, started_at, completed_at, status, findings_count)
SELECT id, 'full', 'manual', NOW() - INTERVAL '3 hours', NOW() - INTERVAL '3 hours' + INTERVAL '4 minutes', 'completed', 5
FROM repositories WHERE url LIKE '%web-app';

INSERT INTO scan_executions (repository_id, scan_type, triggered_by, started_at, completed_at, status, findings_count)
SELECT id, 'targeted', 'manual', NOW() - INTERVAL '6 hours', NOW() - INTERVAL '6 hours' + INTERVAL '6 minutes', 'completed', 1
FROM repositories WHERE url LIKE '%infra-config';

-- Insert 15 synthetic findings distributed across scans
-- Scan 1 (api-service, full): 5 findings - 2 critical, 2 high, 1 medium
INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'semgrep-sql-injection-1', 'semgrep', 'critical', 'vulnerability', 'JS-1001', '[DEMO] SQL Injection in User Query', 'src/db.js', 42, 48, '[DEMO DATA] Unsanitized user input in SQL query', 'Use parameterized queries', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at > NOW() - INTERVAL '3 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'semgrep-cmd-inject-2', 'semgrep', 'critical', 'vulnerability', 'JS-1002', '[DEMO] Command Injection', 'src/shell.js', 15, 21, '[DEMO DATA] Unsafe command execution from input', 'Use child_process with args array, not shell string', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at > NOW() - INTERVAL '3 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'trivy-cve-2024-1234', 'trivy', 'high', 'dependency', 'CVE-2024-1234', '[DEMO] Vulnerable lodash dependency', 'package.json', 1, 1, '[DEMO DATA] lodash has known vulnerabilities', 'npm update lodash', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at > NOW() - INTERVAL '3 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'trivy-cve-2024-5678', 'trivy', 'high', 'dependency', 'CVE-2024-5678', '[DEMO] Vulnerable express-session', 'package.json', 1, 1, '[DEMO DATA] express-session CVE', 'npm update express-session', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at > NOW() - INTERVAL '3 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'gitleaks-aws-key-1', 'gitleaks', 'medium', 'secret', 'GENERIC-101', '[DEMO] AWS Key Pattern in Config', 'config.example.json', 25, 25, '[DEMO DATA] Potential AWS credential pattern', 'Use env vars for credentials', 'ignored'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at > NOW() - INTERVAL '3 hours' LIMIT 1;

-- Scan 2 (api-service, incremental): 4 findings
INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'semgrep-sql-injection-1', 'semgrep', 'critical', 'vulnerability', 'JS-1001', '[DEMO] SQL Injection in User Query', 'src/db.js', 42, 48, '[DEMO DATA] Unsanitized user input in SQL query', 'Use parameterized queries', 'remediated'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at < NOW() - INTERVAL '20 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'trivy-cve-2024-1234', 'trivy', 'high', 'dependency', 'CVE-2024-1234', '[DEMO] Vulnerable lodash dependency', 'package.json', 1, 1, '[DEMO DATA] lodash has known vulnerabilities', 'npm update lodash', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at < NOW() - INTERVAL '20 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'gitleaks-db-string-1', 'gitleaks', 'low', 'secret', 'GENERIC-102', '[DEMO] Database Connection String Pattern', 'src/config.js', 10, 10, '[DEMO DATA] DB connection string in source', 'Move to environment variable', 'false_positive'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at < NOW() - INTERVAL '20 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'semgrep-xss-1', 'semgrep', 'high', 'vulnerability', 'JS-1003', '[DEMO] Stored XSS Vulnerability', 'src/api.js', 67, 73, '[DEMO DATA] Unsanitized user input in DOM', 'Sanitize HTML output', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%api-service' AND se.started_at < NOW() - INTERVAL '20 hours' LIMIT 1;

-- Scan 3 (web-app, full): 5 findings - 1 critical, 2 medium, 2 low
INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'semgrep-csrf-1', 'semgrep', 'critical', 'vulnerability', 'JSX-2001', '[DEMO] CSRF Token Missing', 'src/forms.jsx', 55, 61, '[DEMO DATA] Form submission without CSRF protection', 'Add CSRF token to form', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%web-app' AND se.started_at > NOW() - INTERVAL '4 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'trivy-cve-2024-9999', 'trivy', 'medium', 'dependency', 'CVE-2024-9999', '[DEMO] React version vulnerable', 'package.json', 1, 1, '[DEMO DATA] React has security issue', 'npm update react', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%web-app' AND se.started_at > NOW() - INTERVAL '4 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'trivy-cve-2024-2222', 'trivy', 'medium', 'dependency', 'CVE-2024-2222', '[DEMO] Webpack vulnerable', 'package.json', 1, 1, '[DEMO DATA] Webpack has security issue', 'npm update webpack', 'remediated'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%web-app' AND se.started_at > NOW() - INTERVAL '4 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'gitleaks-token-1', 'gitleaks', 'low', 'secret', 'GENERIC-103', '[DEMO] API Token in Comment', 'src/api.js', 5, 5, '[DEMO DATA] API token visible in code', 'Remove token from source', 'ignored'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%web-app' AND se.started_at > NOW() - INTERVAL '4 hours' LIMIT 1;

INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'gitleaks-key-2', 'gitleaks', 'low', 'secret', 'GENERIC-104', '[DEMO] SSH Private Key Pattern', '.env.example', 42, 42, '[DEMO DATA] SSH key pattern detected', 'Never commit private keys', 'false_positive'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%web-app' AND se.started_at > NOW() - INTERVAL '4 hours' LIMIT 1;

-- Scan 4 (infra-config, targeted): 1 finding
INSERT INTO findings (scan_execution_id, repository_id, external_id, scanner, severity, category, rule_id, rule_name, file_path, start_line, end_line, description, remediation_advice, status)
SELECT se.id, r.id, 'trivy-docker-1', 'trivy', 'high', 'misconfiguration', 'DOCKER-001', '[DEMO] Container runs as root', 'Dockerfile', 15, 15, '[DEMO DATA] No USER directive in Dockerfile', 'Add USER non-root to Dockerfile', 'open'
FROM scan_executions se JOIN repositories r ON se.repository_id = r.id
WHERE r.url LIKE '%infra-config' LIMIT 1;

COMMIT;

-- Verification Report
SELECT '✓ Demo data seed complete' as status;
SELECT COUNT(*) as repositories_created FROM repositories WHERE url LIKE 'https://github.com/demo-org/%';
SELECT COUNT(*) as scans_created FROM scan_executions WHERE repository_id IN (SELECT id FROM repositories WHERE url LIKE 'https://github.com/demo-org/%');
SELECT COUNT(*) as findings_created FROM findings WHERE repository_id IN (SELECT id FROM repositories WHERE url LIKE 'https://github.com/demo-org/%');

-- Summary by severity
SELECT 'Findings by severity:' as summary;
SELECT '  ' || severity || ': ' || COUNT(*) as breakdown
FROM findings WHERE repository_id IN (SELECT id FROM repositories WHERE url LIKE 'https://github.com/demo-org/%')
GROUP BY severity ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END;

-- Summary by scanner
SELECT 'Findings by scanner:' as summary;
SELECT '  ' || scanner || ': ' || COUNT(*) as breakdown
FROM findings WHERE repository_id IN (SELECT id FROM repositories WHERE url LIKE 'https://github.com/demo-org/%')
GROUP BY scanner;
