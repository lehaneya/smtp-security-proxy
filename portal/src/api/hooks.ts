import { useQuery } from '@tanstack/react-query';
import { api, ok, type Schemas } from './client';

export type Me = Schemas['Me'];
export type Customer = Schemas['CustomerView'];
export type PolicyStatus = Schemas['PolicyStatusView'];
export type PolicyVersion = Schemas['PolicyVersionView'];
export type SmtpUser = Schemas['UserView'];
export type CreatedSmtpUser = Schemas['CreatedView'];
export type AuditEvent = Schemas['AuditEventView'];
export type QuarantineMessage = Schemas['QuarantineMessage'];
export type QuarantineHeaders = Schemas['QuarantineHeaders'];
export type BulkResult = Schemas['QuarantineBulkResponse'];
export type TenantOverview = Schemas['TenantOverview'];
export type Deployment = Schemas['DeploymentView'];
export type AuditAction = NonNullable<AuditEvent['action']>;

export const keys = {
  me: ['me'] as const,
  customer: (id: string) => ['customer', id] as const,
  policy: (id: string) => ['policy', id] as const,
  policyStatus: (id: string) => ['policy-status', id] as const,
  versions: (id: string) => ['policy-versions', id] as const,
  smtpUsers: (id: string) => ['smtp-users', id] as const,
  audit: (id: string) => ['audit', id] as const,
  quarantine: (id: string) => ['quarantine', id] as const,
  tenants: ['tenants'] as const,
  deployment: (id: string) => ['deployment', id] as const,
};

export function useMe() {
  return useQuery({
    queryKey: keys.me,
    queryFn: () => ok(api.GET('/api/v1/me')),
    staleTime: Infinity,
  });
}

export function useCustomer(customerId: string) {
  return useQuery({
    queryKey: keys.customer(customerId),
    queryFn: () => ok(api.GET('/api/v1/customers/{customerId}', { params: { path: { customerId } } })),
  });
}

export function usePolicyStatus(customerId: string) {
  return useQuery({
    queryKey: keys.policyStatus(customerId),
    queryFn: () => ok(api.GET('/api/v1/policies/{customerId}/status', { params: { path: { customerId } } })),
    refetchInterval: 30_000,
  });
}

export const AUDIT_ACTIONS: AuditAction[] = [
  'CUSTOMER_CREATE', 'CUSTOMER_UPDATE', 'CUSTOMER_DELETE', 'CUSTOMER_DELETE_REQUESTED',
  'POLICY_UPDATE', 'POLICY_RESTORE', 'POLICY_DELETE',
  'SMTP_USER_CREATE', 'SMTP_USER_PASSWORD_RESET', 'SMTP_USER_DELETE',
  'API_KEY_ISSUE', 'API_KEY_REVOKE', 'AI_PLAN_UPDATE',
  'DEPLOYMENT_APPLY', 'DEPLOYMENT_REMOVE', 'DEPLOYMENT_READY', 'DEPLOYMENT_FAILED',
  'DEPLOYMENT_REMOVED', 'DEPLOYMENT_REMOVE_FAILED',
  'TENANT_STORAGE_PROVISION', 'TENANT_STORAGE_DEPROVISION',
  'QUARANTINE_RELEASE', 'QUARANTINE_DELETE',
];

export function humanize(enumName: string | undefined): string {
  if (!enumName) return '';
  const s = enumName.toLowerCase().replace(/_/g, ' ');
  return s.charAt(0).toUpperCase() + s.slice(1);
}

export function formatTime(iso: string | undefined): string {
  if (!iso) return '—';
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

export function formatBytes(n: number | undefined): string {
  if (n === undefined || n === null) return '—';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
