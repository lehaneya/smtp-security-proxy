import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { useState } from 'react';
import { describe, expect, it } from 'vitest';
import { renderAt } from '../test/render';
import { PagedDataGrid, type PagedColumn } from './PagedDataGrid';
import { readPageState, toQuery, usePagedQuery, type Page } from './usePagedQuery';

interface Row { id: string; name: string }

function List({ total, seen }: { total: number; seen: Record<string, string | number | string[]>[] }) {
  const list = usePagedQuery<Row>(['rows'], async (q) => {
    seen.push(q);
    const page = Number(q.page);
    const size = Number(q.size);
    const content = Array.from({ length: Math.max(0, Math.min(size, total - page * size)) }, (_, i) => ({ id: String(page * size + i), name: `row ${page * size + i}` }));
    return { content, page: { number: page, size, totalElements: total, totalPages: Math.ceil(total / size) } } satisfies Page<Row>;
  });
  const columns: PagedColumn<Row>[] = [
    { id: 'name', header: 'Name', sortKey: 'name', render: (r) => r.name },
    { id: 'plain', header: 'Plain', render: () => 'x' },
  ];
  return <PagedDataGrid label="Rows" noun="rows" columns={columns} rows={list.rows} rowId={(r) => r.id} paging={list} />;
}

function Selectable() {
  const list = usePagedQuery<Row>(['sel'], async () => ({ content: [{ id: 'a', name: 'row a' }], page: { number: 0, size: 25, totalElements: 1, totalPages: 1 } }));
  const [on, setOn] = useState(true);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const columns: PagedColumn<Row>[] = [{ id: 'name', header: 'Name', render: (r) => r.name }];
  return (
    <>
      <button onClick={() => setOn((v) => !v)}>toggle</button>
      <PagedDataGrid label="Rows" noun="rows" columns={columns} rows={list.rows} rowId={(r) => r.id} paging={list}
        selection={on ? { selected, onChange: setSelected } : undefined} />
    </>
  );
}

describe('page state in the URL', () => {
  it('reads page, size, sort and repeated filters, and ignores bad sizes', () => {
    const s = readPageState(new URLSearchParams('page=2&size=50&sort=sender,asc&status=HELD&action=A&action=B'));
    expect(s).toEqual({ page: 2, size: 50, sort: 'sender,asc', filters: { status: ['HELD'], action: ['A', 'B'] } });
    expect(toQuery(s)).toEqual({ page: 2, size: 50, sort: 'sender,asc', status: 'HELD', action: ['A', 'B'] });
    expect(readPageState(new URLSearchParams('size=1000&page=-3'))).toMatchObject({ page: 0, size: 25 });
  });
});

describe('Pager and PagedDataGrid', () => {
  it('pages through the server, keeping page and size in the URL', async () => {
    const seen: Record<string, string | number | string[]>[] = [];
    const { router } = renderAt(<List total={60} seen={seen} />, { path: '/rows', route: '/rows' });
    expect(await screen.findByText('row 0')).toBeInTheDocument();
    expect(screen.getByText('Page 1 of 3')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Previous page' })).toBeDisabled();

    await userEvent.click(screen.getByRole('button', { name: 'Next page' }));
    expect(await screen.findByText('row 25')).toBeInTheDocument();
    expect(router.state.location.search).toBe('?page=1');

    await userEvent.click(screen.getByRole('button', { name: 'Last page' }));
    expect(await screen.findByText('row 50')).toBeInTheDocument();
    expect(screen.getByText('Page 3 of 3')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Next page' })).toBeDisabled();
    expect(seen.at(-1)).toMatchObject({ page: 2, size: 25 });
  });

  it('sorts on the server, only on allow-listed columns', async () => {
    const seen: Record<string, string | number | string[]>[] = [];
    const { router } = renderAt(<List total={3} seen={seen} />, { path: '/rows', route: '/rows' });
    await screen.findByText('row 0');
    await userEvent.click(screen.getByText('Name'));
    await waitFor(() => expect(router.state.location.search).toBe('?sort=name%2Casc'));
    await userEvent.click(screen.getByText('Name'));
    await waitFor(() => expect(router.state.location.search).toBe('?sort=name%2Cdesc'));
    await userEvent.click(screen.getByText('Plain'));
    expect(router.state.location.search).toBe('?sort=name%2Cdesc');
    expect(seen.at(-1)).toMatchObject({ sort: 'name,desc' });
  });

  it('steps back when the page is past the end, e.g. after deletes', async () => {
    const seen: Record<string, string | number | string[]>[] = [];
    const { router } = renderAt(<List total={30} seen={seen} />, { path: '/rows?page=4', route: '/rows' });
    expect(await screen.findByText('row 25')).toBeInTheDocument();
    expect(router.state.location.search).toBe('?page=1');
  });

  it('survives selection being turned off and on, e.g. a status filter leaving Held', async () => {
    renderAt(<Selectable />, { path: '/rows', route: '/rows' });
    await screen.findByText('row a');
    expect(screen.getAllByRole('checkbox').length).toBeGreaterThan(0);
    await userEvent.click(screen.getByText('toggle'));
    expect(screen.getByText('row a')).toBeInTheDocument();
    expect(screen.queryAllByRole('checkbox')).toHaveLength(0);
    await userEvent.click(screen.getByText('toggle'));
    expect(screen.getAllByRole('checkbox').length).toBeGreaterThan(0);
  });

  it('shows the empty state', async () => {
    renderAt(<List total={0} seen={[]} />, { path: '/rows', route: '/rows' });
    expect(await screen.findByText('Nothing here yet.')).toBeInTheDocument();
    expect(screen.getByText('Page 0 of 0')).toBeInTheDocument();
  });
});
