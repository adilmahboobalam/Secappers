// Error shape from docs/api/openapi.yaml (components.schemas.Error).
import type { ErrorRequestHandler, RequestHandler } from 'express';
import { ZodError } from 'zod';

export type ErrorCode =
  | 'unauthenticated'
  | 'device_revoked'
  | 'device_required'
  | 'email_not_verified'
  | 'recent_sign_in_required'
  | 'not_found'
  | 'conflict'
  | 'version_conflict'
  | 'item_exists'
  | 'chunks_missing'
  | 'quota_exceeded'
  | 'file_too_large'
  | 'account_deleted'
  | 'invalid_rewrap'
  | 'lock_boundary'
  | 'validation_failed'
  | 'vault_not_set_up'
  | 'feed_expired'
  | 'feature_disabled'
  | 'rate_limited'
  | 'invalid_token'
  | 'invalid_code'
  | 'too_many_attempts'
  | 'internal';

export class AppError extends Error {
  constructor(
    readonly status: number,
    readonly code: ErrorCode,
    message: string,
    readonly details?: Record<string, unknown>,
  ) {
    super(message);
  }
}

export const notFound = (what = 'Item') => new AppError(404, 'not_found', `${what} not found.`);

export const unknownRoute: RequestHandler = (_req, _res, next) => {
  next(new AppError(404, 'not_found', 'No such endpoint.'));
};

export const errorHandler: ErrorRequestHandler = (err, req, res, _next) => {
  const requestId = res.locals.requestId as string | undefined;
  let e: AppError;

  if (err instanceof AppError) {
    e = err;
  } else if (err instanceof ZodError) {
    e = new AppError(422, 'validation_failed', 'The request is not valid.', {
      issues: err.issues.map((i) => ({ path: i.path.join('.'), message: i.message })),
    });
  } else if (err?.type === 'entity.parse.failed') {
    e = new AppError(400, 'validation_failed', 'The request body is not valid JSON.');
  } else if (err?.type === 'entity.too.large') {
    e = new AppError(413, 'validation_failed', 'The request body is too large.');
  } else {
    console.error(`[${requestId}] ${req.method} ${req.path}`, err);
    e = new AppError(500, 'internal', 'Something went wrong on the server. Try again.');
  }

  res.status(e.status).json({
    error: { code: e.code, message: e.message, ...(e.details ? { details: e.details } : {}), requestId },
  });
};
