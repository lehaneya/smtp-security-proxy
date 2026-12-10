/** RFC 9457 problem details as management-api sends them (9c), plus policy pointers. */
export interface PolicyError {
  pointer: string;
  message: string;
  line?: number;
  column?: number;
}

export interface Problem {
  status: number;
  title?: string;
  detail?: string;
  errors?: PolicyError[];
}

export class ApiError extends Error {
  readonly status: number;
  readonly problem: Problem;
  readonly headers: Headers;

  constructor(status: number, problem: Problem, headers: Headers) {
    super(problem.detail || problem.title || `HTTP ${status}`);
    this.status = status;
    this.problem = problem;
    this.headers = headers;
  }
}

/** Builds an ApiError from any failed response: problem+json, plain text or nothing. */
export async function toApiError(res: Response): Promise<ApiError> {
  let problem: Problem = { status: res.status };
  const type = res.headers.get('Content-Type') ?? '';
  try {
    if (type.includes('json')) {
      const body = await res.json();
      problem = { status: res.status, ...(typeof body === 'object' && body ? body : {}) };
    } else {
      const text = (await res.text()).trim();
      if (text) problem = { status: res.status, detail: text.slice(0, 500) };
    }
  } catch {
    /* body unreadable: keep the status alone */
  }
  if (!problem.detail && !problem.title) problem.title = defaultTitle(res.status);
  return new ApiError(res.status, problem, res.headers);
}

export function defaultTitle(status: number): string {
  switch (status) {
    case 401: return 'Your session has expired. Sign in again.';
    case 403: return "You don't have access to this.";
    case 404: return 'Not found.';
    case 409: return 'Conflict.';
    case 412: return 'Someone else changed this first.';
    case 428: return 'This change needs a version check.';
    case 429: return 'Too many requests. Try again shortly.';
    case 502: case 503: case 504: return 'The service is unavailable. Try again shortly.';
    default: return `Request failed (HTTP ${status}).`;
  }
}

export function errorMessage(e: unknown): string {
  if (e instanceof ApiError) return e.problem.detail || e.problem.title || e.message;
  if (e instanceof Error) return e.message;
  return String(e);
}
