import { useParams } from 'react-router';

/** The tenant a /c/:customerId/... screen is about. */
export function useCustomerId(): string {
  const { customerId } = useParams();
  if (!customerId) throw new Error('No customer in the URL');
  return customerId;
}

export const CUSTOMER_ID = /^[a-z][a-z0-9_]{1,62}$/;
