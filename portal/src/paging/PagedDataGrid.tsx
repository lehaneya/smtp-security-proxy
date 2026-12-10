import {
  Button, DataGrid, DataGridBody, DataGridCell, DataGridHeader, DataGridHeaderCell, DataGridRow,
  MessageBar, MessageBarActions, MessageBarBody, Skeleton, SkeletonItem, Text, createTableColumn,
  makeStyles, tokens, type SortDirection, type TableColumnDefinition, type TableColumnId,
  type TableRowId,
} from '@fluentui/react-components';
import type { ReactNode } from 'react';
import { errorMessage } from '../api/problem';
import { Pager } from './Pager';

export interface PagedColumn<T> {
  id: string;
  header: string;
  render: (row: T) => ReactNode;
  /** The API's sort name; only allow-listed columns get one. Absent = not sortable. */
  sortKey?: string;
  minWidth?: number;
}

const useStyles = makeStyles({
  state: { padding: tokens.spacingVerticalXL, textAlign: 'center' },
  grid: { overflowX: 'auto' },
  unsortable: { cursor: 'default' },
  selectionNote: { color: tokens.colorNeutralForeground3 },
});

export interface PagedDataGridProps<T> {
  label: string;
  columns: PagedColumn<T>[];
  rows: T[];
  rowId: (row: T) => string;
  /** From usePagedQuery. */
  paging: {
    state: { page: number; size: number; sort?: string };
    totalPages: number;
    totalElements: number;
    isLoading: boolean;
    isFetching: boolean;
    isError: boolean;
    error: unknown;
    refetch: () => unknown;
    setPage: (n: number) => void;
    setSize: (n: number) => void;
    setSort: (s: string | undefined) => void;
  };
  noun?: string;
  empty?: ReactNode;
  /** Multi-select on the current page only. */
  selection?: { selected: Set<string>; onChange: (s: Set<string>) => void };
  onRowClick?: (row: T) => void;
}

/**
 * Fluent's DataGrid with the 9c paging contract: the server sorts, only on allow-listed columns;
 * the grid shows loading, empty and error states and a Pager below.
 */
export function PagedDataGrid<T>(props: PagedDataGridProps<T>) {
  const { label, columns, rows, rowId, paging, noun, empty, selection, onRowClick } = props;
  const s = useStyles();

  const [sortField, sortDir] = (paging.state.sort ?? '').split(',');
  const sortColumn = columns.find((c) => c.sortKey && c.sortKey === sortField)?.id;
  const sortState = sortColumn
    ? { sortColumn: sortColumn as TableColumnId, sortDirection: (sortDir === 'desc' ? 'descending' : 'ascending') as SortDirection }
    : undefined;

  const defs: TableColumnDefinition<T>[] = columns.map((c) =>
    createTableColumn<T>({
      columnId: c.id,
      renderHeaderCell: () => c.header,
      renderCell: c.render,
      // Fluent treats a column as sortable when compare takes arguments; returning 0 keeps
      // the server's order.
      compare: c.sortKey ? (_a: T, _b: T) => 0 : undefined,
    }),
  );

  if (paging.isError && rows.length === 0) {
    return (
      <MessageBar intent="error">
        <MessageBarBody>{errorMessage(paging.error)}</MessageBarBody>
        <MessageBarActions>
          <Button onClick={() => paging.refetch()}>Retry</Button>
        </MessageBarActions>
      </MessageBar>
    );
  }

  return (
    <div aria-busy={paging.isFetching}>
      {selection && (
        <Text size={200} className={s.selectionNote}>
          Selection covers this page only.
        </Text>
      )}
      <div className={s.grid}>
        <DataGrid
          // Fluent fixes selectedItems as controlled or not on mount; switching selection on or
          // off (e.g. the status filter leaving Held) must remount, or it reads an undefined set.
          key={selection ? 'selectable' : 'plain'}
          aria-label={label}
          items={rows}
          columns={defs}
          getRowId={rowId}
          sortable
          sortState={sortState}
          onSortChange={(_, d) => {
            const col = columns.find((c) => c.id === d.sortColumn);
            if (!col?.sortKey) return;
            paging.setSort(`${col.sortKey},${d.sortDirection === 'descending' ? 'desc' : 'asc'}`);
          }}
          selectionMode={selection ? 'multiselect' : undefined}
          selectedItems={selection?.selected as Set<TableRowId> | undefined}
          onSelectionChange={(_, d) => selection?.onChange(new Set([...d.selectedItems].map(String)))}
          resizableColumns={false}
        >
          <DataGridHeader>
            <DataGridRow selectionCell={selection ? { checkboxIndicator: { 'aria-label': 'Select all rows on this page' } } : undefined}>
              {({ columnId, renderHeaderCell }) => {
                const col = columns.find((c) => c.id === columnId);
                return (
                  <DataGridHeaderCell
                    className={col?.sortKey ? undefined : s.unsortable}
                    style={col?.minWidth ? { minWidth: col.minWidth } : undefined}
                  >
                    {renderHeaderCell()}
                  </DataGridHeaderCell>
                );
              }}
            </DataGridRow>
          </DataGridHeader>
          <DataGridBody<T>>
            {({ item, rowId: id }) => (
              <DataGridRow<T>
                key={id}
                selectionCell={selection ? { checkboxIndicator: { 'aria-label': 'Select row' } } : undefined}
                onClick={onRowClick ? (e: React.MouseEvent<HTMLElement>) => {
                  // Clicks on the checkbox select; anywhere else opens the row.
                  if ((e.target as HTMLElement).closest('[role="checkbox"],input,button,a')) return;
                  onRowClick(item);
                } : undefined}
                style={onRowClick ? { cursor: 'pointer' } : undefined}
              >
                {({ renderCell }) => <DataGridCell>{renderCell(item)}</DataGridCell>}
              </DataGridRow>
            )}
          </DataGridBody>
        </DataGrid>
      </div>
      {paging.isLoading && (
        <Skeleton aria-label="Loading" className={s.state}>
          <SkeletonItem />
          <SkeletonItem />
          <SkeletonItem />
        </Skeleton>
      )}
      {!paging.isLoading && rows.length === 0 && <div className={s.state}>{empty ?? <Text>Nothing here yet.</Text>}</div>}
      <Pager
        page={paging.state.page}
        totalPages={paging.totalPages}
        totalElements={paging.totalElements}
        size={paging.state.size}
        onPage={paging.setPage}
        onSize={paging.setSize}
        disabled={paging.isFetching && paging.isLoading}
        noun={noun}
      />
    </div>
  );
}
