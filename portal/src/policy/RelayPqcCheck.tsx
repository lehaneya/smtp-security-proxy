import { Button, MessageBar, MessageBarBody, MessageBarTitle, Text } from '@fluentui/react-components';
import { ShieldCheckmarkRegular } from '@fluentui/react-icons';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { api, ok, type Schemas } from '../api/client';
import { errorMessage } from '../api/problem';

type Result = Schemas['RelayPqcCheckResult'];

/** Microsoft 365 / Exchange Online hosts (smart hosts, MX and submission endpoints). */
const MICROSOFT_365 = /(^|\.)(outlook\.com|office365\.com)$/i;

const key = (customerId: string, host: string, port: number) => ['relay-pqc-check', customerId, host.toLowerCase(), port] as const;

/**
 * Pre-flight check for "Require post-quantum TLS" (#85). With the switch on, a relay that can't
 * do a hybrid key exchange gets no mail at all, so the switch shows a warning until the host
 * (as currently typed, saved or not) has passed a check in this session.
 */
export function RelayPqcCheck({ customerId, host, port, required }: {
  customerId: string;
  host: unknown;
  port: unknown;
  required: boolean;
}) {
  const h = typeof host === 'string' ? host.trim() : '';
  const p = typeof port === 'number' && port > 0 ? port : 25;
  const qc = useQueryClient();
  // Results live in the query cache, keyed by host and port, so they survive the section closing.
  const cached = useQuery<Result | null>({
    queryKey: key(customerId, h, p),
    queryFn: () => null,
    enabled: false,
    staleTime: Infinity,
  });
  const check = useMutation({
    mutationFn: () => ok(api.POST('/api/v1/policies/{customerId}/relay/pqc-check', {
      params: { path: { customerId } },
      body: { host: h, port: p },
    })),
    onSuccess: (r) => qc.setQueryData(key(customerId, h, p), r),
  });
  const r = cached.data ?? null;
  const microsoft = MICROSOFT_365.test(h);

  return (
    <>
      <div>
        <Button icon={<ShieldCheckmarkRegular />} disabled={!h || check.isPending} onClick={() => check.mutate()}>
          {check.isPending ? 'Checking…' : 'Check post-quantum TLS'}
        </Button>
      </div>
      <Text size={200}>
        Connects to the mail server, completes STARTTLS with only hybrid post-quantum key exchange on offer, and quits. No mail is sent.
      </Text>
      {microsoft && (
        <MessageBar intent={required ? 'warning' : 'info'}>
          <MessageBarBody>
            <MessageBarTitle>Microsoft 365</MessageBarTitle>
            Microsoft 365 doesn't offer a post-quantum key exchange yet (TLS 1.3 with P-256/P-384 only, measured December 2026).
            Leave this switch off: mail still goes over TLS 1.3 with a verified certificate. Run the check to see the current state.
          </MessageBarBody>
        </MessageBar>
      )}
      {check.isError && (
        <MessageBar intent="error"><MessageBarBody>{errorMessage(check.error)}</MessageBarBody></MessageBar>
      )}
      {r?.postQuantum && (
        <MessageBar intent="success">
          <MessageBarBody>
            <MessageBarTitle>Ready</MessageBarTitle>
            {r.host}:{r.port} negotiated {r.protocol} with {r.namedGroup ?? 'a hybrid group'}.
          </MessageBarBody>
        </MessageBar>
      )}
      {r && !r.postQuantum && (
        <MessageBar intent={required ? 'error' : 'warning'}>
          <MessageBarBody>
            <MessageBarTitle>{required ? 'Mail would be deferred' : 'Not ready'}</MessageBarTitle>
            {r.host}:{r.port}: {r.error}
          </MessageBarBody>
        </MessageBar>
      )}
      {required && !r && h && (
        <MessageBar intent="warning">
          <MessageBarBody>
            <MessageBarTitle>Not checked</MessageBarTitle>
            If {h}:{p} can't do a hybrid post-quantum key exchange, every message is deferred. Check it before you save.
          </MessageBarBody>
        </MessageBar>
      )}
    </>
  );
}
