// Shared test doubles. The fake D1 keeps a tiny in-memory `devices` table and
// records every call, so tests can assert that rejected requests never reach
// the database.

export class FakeD1Database {
    constructor(devices = {}) {
        this.devices = new Map(Object.entries(devices))
        this.calls = []
    }

    exec(query) {
        this.calls.push(query)
    }

    prepare(query) {
        return {
            bind: (...bindings) => ({
                run: async () => this.run(query, bindings),
            }),
            run: async () => this.run(query, []),
        }
    }

    async run(query, bindings) {
        this.calls.push(query)

        if (query.includes('SELECT COUNT(*)')) {
            return { results: [{ rowCount: this.devices.size }] }
        }

        if (query.includes('FROM `devices` WHERE `key` = ?')) {
            const token = this.devices.get(bindings[0])
            return { results: token === undefined ? [] : [{ token, device_type: 'ios' }] }
        }

        if (query.startsWith('INSERT INTO `devices`')) {
            this.devices.set(bindings[0], bindings[1])
            return { results: [] }
        }

        if (query.includes('FROM `authorization`')) {
            return {
                results: [{
                    token: 'test-authorization-token',
                    time: String(Math.floor(Date.now() / 1000)),
                }],
            }
        }

        return { results: [] }
    }
}

export const PATH_SECRET = 'test-path-secret-0123456789abcdef'
export const BASIC_AUTH = 'family:test-password-0123456789abcdef'
export const AUTH_HEADER = 'Basic ' + btoa(BASIC_AUTH)

export function secureEnv(overrides = {}) {
    return {
        database: new FakeD1Database({ knownDeviceKey: 'aabbccdd' }),
        PATH_SECRET,
        BASIC_AUTH,
        ALLOW_QUERY_NUMS: 'true',
        ...overrides,
    }
}

// Runs one request through the worker. APNs is replaced by a recorder so a
// test can tell whether a notification would really have been sent.
export async function call(worker, env, path, init = {}) {
    const pending = []
    const apnsRequests = []
    const originalFetch = globalThis.fetch

    globalThis.fetch = async (url, fetchInit) => {
        apnsRequests.push({ url: String(url), body: JSON.parse(fetchInit.body) })
        return new Response(null, { status: 200 })
    }

    try {
        const response = await worker.fetch(
            new Request('https://worker.example' + path, init),
            env,
            { waitUntil: (promise) => pending.push(promise) },
        )
        await Promise.all(pending)
        return { response, apnsRequests }
    } finally {
        globalThis.fetch = originalFetch
    }
}

export function pushInit(payload, headers = {}) {
    return {
        method: 'POST',
        headers: {
            'content-type': 'application/json',
            authorization: AUTH_HEADER,
            ...headers,
        },
        body: typeof payload === 'string' ? payload : JSON.stringify(payload),
    }
}
