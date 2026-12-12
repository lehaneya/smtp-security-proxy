import {
  Button, Card, CardHeader, MessageBar, MessageBarBody, MessageBarTitle, Text, Title3,
} from '@fluentui/react-components';
import { SendRegular } from '@fluentui/react-icons';
import { useMutation } from '@tanstack/react-query';
import { api, ok } from '../api/client';
import { errorMessage } from '../api/problem';
import { useCustomerId } from '../layout/tenant';
import { PolicyWorkspace } from '../policy/PolicyWorkspace';

export function PolicyPage() {
  const customerId = useCustomerId();
  return (
    <PolicyWorkspace
      key={customerId}
      customerId={customerId}
      title="Policy"
      sections={['scanning', 'ai', 'rules', 'relay', 'quarantine', 'domains', 'limits', 'webhook']}
      showRaw
    />
  );
}

export function DomainsPage() {
  const customerId = useCustomerId();
  return <PolicyWorkspace key={customerId} customerId={customerId} title="Domains & limits" sections={['domains', 'limits']} />;
}

export function WebhookPage() {
  const customerId = useCustomerId();
  return (
    <PolicyWorkspace
      key={customerId}
      customerId={customerId}
      title="Webhook"
      sections={['webhook']}
      footer={({ dirty, saved }) => <WebhookTest customerId={customerId} disabledReason={!saved ? 'Save a policy first.' : dirty ? 'Save your changes first: the test uses the saved webhook.' : undefined} />}
    />
  );
}

function WebhookTest({ customerId, disabledReason }: { customerId: string; disabledReason?: string }) {
  const test = useMutation({
    mutationFn: () => ok(api.POST('/api/v1/policies/{customerId}/webhook/test', { params: { path: { customerId } } })),
  });
  const r = test.data;
  return (
    <Card>
      <CardHeader header={<Title3 as="h2">Test send</Title3>} description={<Text>Sends one signed sample alert, marked <code>"test": true</code>, to the saved URL.</Text>} />
      <div>
        <Button icon={<SendRegular />} disabled={!!disabledReason || test.isPending} onClick={() => test.mutate()}>
          {test.isPending ? 'Sending…' : 'Send test alert'}
        </Button>
      </div>
      {disabledReason && <Text>{disabledReason}</Text>}
      {test.isError && (
        <MessageBar intent="error"><MessageBarBody>{errorMessage(test.error)}</MessageBarBody></MessageBar>
      )}
      {r && (
        <MessageBar intent={r.delivered ? 'success' : 'error'}>
          <MessageBarBody>
            <MessageBarTitle>{r.delivered ? 'Delivered' : 'Not delivered'}</MessageBarTitle>
            {r.url} answered {r.statusCode ?? 'nothing'}{r.error ? ` (${r.error})` : ''} in {r.durationMs} ms
            {r.signed ? ', signed.' : ', unsigned (no secret set).'}
          </MessageBarBody>
        </MessageBar>
      )}
    </Card>
  );
}
