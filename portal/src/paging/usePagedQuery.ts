import { keepPreviousData, useQuery, type QueryKey } from '@tanstack/react-query';
import { useCallback, useEffect, useMemo } from 'react';
import { useSearchParams } from 'react-router';

/** The 9c list contract, the same for every list in both services. */
export interface Page<T> {
  content?: T[];
  page?: { size?: number; number?: number; totalElements?: number; totalPages?: number };
}

export const PAGE_SIZES = [25, 50, 100] as const;

export interface PageState {
  page: number;
  size: number;
  /** e.g. "receivedAt,desc"; undefined = the server's default order. */
  sort?: string;
  /** Every other query parameter: the list's filters. */
  filters: Record<string, string[]>;
}

const RESERVED = new Set(['page', 'size', 'sort']);

export function readPageState(params: URLSearchParams): PageState {
  const page = Math.max(0, Number.parseInt(params.get('page') ?? '0', 10) || 0);
  const sizeRaw = Number.parseInt(params.get('size') ?? '', 10);
  const size = (PAGE_SIZES as readonly number[]).includes(sizeRaw) ? sizeRaw : PAGE_SIZES[0];
  const filters: Record<string, string[]> = {};
  params.forEach((v, k) => {
    if (!RESERVED.has(k) && v !== '') (filters[k] ??= []).push(v);
  });
  return { page, size, sort: params.get('sort') ?? undefined, filters };
}

/** Query object for the typed client; repeated filters stay arrays. */
export function toQuery(state: PageState): Record<string, string | number | string[]> {
  const q: Record<string, string | number | string[]> = { page: state.page, size: state.size };
  if (state.sort) q.sort = state.sort;
  for (const [k, v] of Object.entries(state.filters)) q[k] = v.length === 1 ? v[0] : v;
  return q;
}

/**
 * A server-paged list whose page, size, sort and filters live in the URL query string, so deep
 * links, refresh and the back button work. The previous page stays on screen while the next loads.
 */
export function usePagedQuery<T>(
  key: QueryKey,
  fetchPage: (query: Record<string, string | number | string[]>) => Promise<Page<T>>,
  options: { enabled?: boolean; refetchInterval?: number } = {},
) {
  const [params, setParams] = useSearchParams();
  const state = useMemo(() => readPageState(params), [params]);
  const query = useMemo(() => toQuery(state), [state]);

  const result = useQuery({
    queryKey: [...key, query],
    queryFn: () => fetchPage(query),
    placeholderData: keepPreviousData,
    enabled: options.enabled,
    refetchInterval: options.refetchInterval,
  });

  const update = useCallback(
    (change: (p: URLSearchParams) => void, resetPage = true) => {
      setParams((prev) => {
        const next = new URLSearchParams(prev);
        change(next);
        if (resetPage) next.delete('page');
        return next;
      });
    },
    [setParams],
  );

  const setPage = useCallback((page: number) => update((p) => (page > 0 ? p.set('page', String(page)) : p.delete('page')), false), [update]);
  const setSize = useCallback((size: number) => update((p) => p.set('size', String(size))), [update]);
  const setSort = useCallback((sort: string | undefined) => update((p) => (sort ? p.set('sort', sort) : p.delete('sort'))), [update]);
  const setFilter = useCallback(
    (name: string, value: string | string[] | undefined) =>
      update((p) => {
        p.delete(name);
        for (const v of Array.isArray(value) ? value : value ? [value] : []) if (v !== '') p.append(name, v);
      }),
    [update],
  );
  const clearFilters = useCallback(
    () => update((p) => Object.keys(state.filters).forEach((k) => p.delete(k))),
    [update, state.filters],
  );

  const totalPages = result.data?.page?.totalPages ?? 0;
  const totalElements = result.data?.page?.totalElements ?? 0;

  // A page past the end (after deletes, or an old link): step back to the last page.
  useEffect(() => {
    if (!result.isPlaceholderData && result.isSuccess && state.page > 0 && state.page >= totalPages) {
      setPage(Math.max(0, totalPages - 1));
    }
  }, [result.isPlaceholderData, result.isSuccess, state.page, totalPages, setPage]);

  return {
    ...result,
    rows: result.data?.content ?? [],
    state,
    totalPages,
    totalElements,
    setPage,
    setSize,
    setSort,
    setFilter,
    clearFilters,
  };
}
