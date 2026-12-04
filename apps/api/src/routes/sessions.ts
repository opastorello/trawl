import { PoolExhaustedError } from "@trawl/browser"
import { type CaptchaType, normalizeProxy, RequestBudget, RequestValidationError, validateSessionId } from "@trawl/tiers"
import type { CreateBrowserSession, SessionEvalRequest } from "@trawl/types"
import { Elysia } from "elysia"
import { getDeps, getPool } from "../deps"

export function sessionsRoute(deps = getDeps, poolReady: () => unknown = getPool) {
  const sessions = () => {
    if (!poolReady()) throw new RequestValidationError("Browser pool initializing", 503)
    const manager = deps().sessions
    if (!manager) throw new RequestValidationError("Browser sessions are unavailable", 503)
    return manager
  }
  return new Elysia()
    .onError(({ error, set }) => {
      if (error instanceof RequestValidationError || error instanceof PoolExhaustedError) {
        set.status = error instanceof RequestValidationError ? error.statusCode : 429
        return { error: error.message }
      }
      set.status = 500
      return { error: error instanceof Error ? error.message : String(error) }
    })
    .post("/sessions", async ({ body, set }) => {
      if (typeof body !== "object" || body === null || Array.isArray(body))
        throw new RequestValidationError("Request body must be a JSON object", 400)
      const input = body as CreateBrowserSession
      if (input.id !== undefined) validateSessionId(input.id)
      for (const field of ["headful", "ignoreCertificateErrors", "keepPage", "publicOnly"] as const) {
        if (input[field] !== undefined && typeof input[field] !== "boolean")
          throw new RequestValidationError(`${field} must be a boolean`, 400)
      }
      if (input.proxy !== undefined && typeof input.proxy !== "string")
        throw new RequestValidationError("proxy must be a URL string", 400)
      if (input.proxy !== undefined && !input.proxy.trim())
        throw new RequestValidationError("proxy must not be empty", 400)
      const result = await sessions().create({
        id: input.id,
        proxy: normalizeProxy(input.proxy),
        headful: input.headful,
        ignoreCertificateErrors: input.ignoreCertificateErrors,
        keepPage: input.keepPage,
        publicOnly: input.publicOnly,
      })
      set.status = 201
      return result
    })
    .get("/sessions", async () => ({ sessions: await sessions().list() }))
    .post("/sessions/:id/eval", async ({ params, body }) => {
      if (typeof body !== "object" || body === null || Array.isArray(body))
        throw new RequestValidationError("Request body must be a JSON object", 400)
      const input = body as SessionEvalRequest
      if (typeof input.expression !== "string" || !input.expression.trim())
        throw new RequestValidationError("expression must be a non-empty string", 400)
      if (
        input.maxTimeout !== undefined &&
        (typeof input.maxTimeout !== "number" || !Number.isFinite(input.maxTimeout) || input.maxTimeout < 1)
      )
        throw new RequestValidationError("maxTimeout must be a positive number", 400)
      const budget = new RequestBudget(input.maxTimeout ?? deps().defaultMaxTimeout ?? 60_000)
      try {
        return { value: await sessions().evaluate(params.id, input.expression, budget) }
      } finally {
        budget.dispose()
      }
    })
    .get("/sessions/:id/cookies", async ({ params }) => {
      const budget = new RequestBudget(deps().defaultMaxTimeout ?? 60_000)
      try {
        return { cookies: await sessions().cookies(params.id, budget) }
      } finally {
        budget.dispose()
      }
    })
    .post("/sessions/:id/click", async ({ params, body }) => {
      if (typeof body !== "object" || body === null || Array.isArray(body))
        throw new RequestValidationError("Request body must be a JSON object", 400)
      const input = body as { selector?: string; text?: string; x?: number; y?: number; maxTimeout?: number }
      if (!input.selector && !input.text && (input.x === undefined || input.y === undefined))
        throw new RequestValidationError("click requires selector, text, or x/y coordinates", 400)
      if (
        input.maxTimeout !== undefined &&
        (typeof input.maxTimeout !== "number" || !Number.isFinite(input.maxTimeout) || input.maxTimeout < 1)
      )
        throw new RequestValidationError("maxTimeout must be a positive number", 400)
      const budget = new RequestBudget(input.maxTimeout ?? deps().defaultMaxTimeout ?? 30_000)
      try {
        await sessions().click(params.id, budget, { selector: input.selector, text: input.text, x: input.x, y: input.y })
        return { status: "ok" }
      } finally {
        budget.dispose()
      }
    })
    .post("/sessions/:id/type", async ({ params, body }) => {
      if (typeof body !== "object" || body === null || Array.isArray(body))
        throw new RequestValidationError("Request body must be a JSON object", 400)
      const input = body as { selector: string; text: string; maxTimeout?: number }
      if (typeof input.selector !== "string" || !input.selector.trim())
        throw new RequestValidationError("selector must be a non-empty string", 400)
      if (typeof input.text !== "string")
        throw new RequestValidationError("text must be a string", 400)
      if (
        input.maxTimeout !== undefined &&
        (typeof input.maxTimeout !== "number" || !Number.isFinite(input.maxTimeout) || input.maxTimeout < 1)
      )
        throw new RequestValidationError("maxTimeout must be a positive number", 400)
      const budget = new RequestBudget(input.maxTimeout ?? deps().defaultMaxTimeout ?? 30_000)
      try {
        await sessions().type(params.id, budget, input.selector, input.text)
        return { status: "ok" }
      } finally {
        budget.dispose()
      }
    })
    .post("/sessions/:id/solveCaptchas", async ({ params, body }) => {
      const input =
        typeof body === "object" && body !== null && !Array.isArray(body)
          ? (body as { maxTimeout?: number; awaitTypes?: string[] })
          : {}
      if (
        input.maxTimeout !== undefined &&
        (typeof input.maxTimeout !== "number" || !Number.isFinite(input.maxTimeout) || input.maxTimeout < 1)
      )
        throw new RequestValidationError("maxTimeout must be a positive number", 400)
      const validTypes: CaptchaType[] = [
        "turnstile",
        "recaptcha",
        "hcaptcha",
        "geetest",
        "altcha",
        "friendly-captcha",
        "cap",
        "shumei",
        "baxia-nc",
      ]
      let awaitTypes: CaptchaType[] | undefined
      if (input.awaitTypes !== undefined) {
        if (!Array.isArray(input.awaitTypes) || !input.awaitTypes.every((t) => validTypes.includes(t as CaptchaType)))
          throw new RequestValidationError(`awaitTypes must be an array of: ${validTypes.join(", ")}`, 400)
        awaitTypes = input.awaitTypes as CaptchaType[]
      }
      const budget = new RequestBudget(input.maxTimeout ?? deps().defaultMaxTimeout ?? 180_000)
      try {
        const result = await sessions().solveCaptchas(params.id, budget, awaitTypes)
        return { attempted: result.attempted, solved: result.solved }
      } finally {
        budget.dispose()
      }
    })
    .delete("/sessions/:id", async ({ params }) => {
      await sessions().destroy(params.id)
      return { status: "ok" }
    })
}
