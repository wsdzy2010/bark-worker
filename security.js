// Security layer in front of the upstream Bark worker.
//
// The upstream code trusts anyone who can reach the URL: registration needs no
// credentials, ROOT_PATH is only an alias, and a notification can be sent from
// a plain link. This module closes those doors before a request reaches the
// upstream handler or the database. See SECURITY.md for the reasoning.

const MIN_PATH_SECRET_LENGTH = 24
const MIN_PASSWORD_LENGTH = 16
const MAX_REGISTER_WINDOW_MS = 7 * 24 * 60 * 60 * 1000

// A push is plain text plus a few display options. APNs itself refuses
// payloads over 4 KB, so nothing legitimate is larger than this.
const MAX_PUSH_BYTES = 6000
const MAX_BATCH_DEVICES = 10
const TEXT_LIMITS = { title: 200, subtitle: 200, body: 3000, group: 60 }
const ALLOWED_LEVELS = ['active', 'timeSensitive', 'passive']
const LINK_FIELDS = ['url', 'icon', 'image']
const DEVICE_KEY = /^[A-Za-z0-9]{1,64}$/
const SAFE_TOKEN = /^[A-Za-z0-9_.-]{1,64}$/

// Text that a phone could turn into something tappable: any scheme://, a
// www. prefix, or a bare domain under a common ending. Keep in step with the
// sender's own filter (family-daily: family_daily/safety.py).
const LINK_IN_TEXT = new RegExp(
    '[a-z][a-z0-9+.-]*://' +
    '|www\\.' +
    '|[a-z0-9-]+\\.(?:com|cn|net|org|top|xyz|vip|cc|info|io|co|me|ly|link|click|shop|site|online|live|app|icu|club|work|fun|tv|ru|biz|pro|mobi|asia|ltd|store|tech|dev|page|gg|to|su|pw|tk|ml|ga|cf|gq)(?![a-z0-9-])',
    'i',
)

function json(status, message) {
    return new Response(JSON.stringify({
        code: status,
        message,
        timestamp: Math.floor(Date.now() / 1000),
    }), {
        status,
        headers: { 'content-type': 'application/json' },
    })
}

const notFound = () => json(404, 'not found')

function constantTimeEqual(a, b) {
    if (typeof a !== 'string' || typeof b !== 'string') { return false }
    if (a.length !== b.length) { return false }
    let diff = 0
    for (let i = 0; i < a.length; i++) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i)
    }
    return diff === 0
}

// Returns the settings, or undefined when the server is not safely configured.
function readConfig(env) {
    const pathSecret = String(env.PATH_SECRET || '').replace(/^\/+|\/+$/g, '')
    if (!new RegExp(`^[A-Za-z0-9_-]{${MIN_PATH_SECRET_LENGTH},}$`).test(pathSecret)) {
        return undefined
    }

    // Printable ASCII only: that is what a Basic Auth header can carry safely.
    const basicAuth = String(env.BASIC_AUTH || '')
    const separator = basicAuth.indexOf(':')
    if (!/^[\x21-\x7e]+$/.test(basicAuth) || separator < 1 || basicAuth.length - separator - 1 < MIN_PASSWORD_LENGTH) {
        return undefined
    }

    return { pathSecret, basicAuth }
}

function isAuthorized(request, basicAuth) {
    return constantTimeEqual(request.headers.get('authorization') || '', 'Basic ' + btoa(basicAuth))
}

const unauthorized = () => new Response('Unauthorized', {
    status: 401,
    headers: { 'content-type': 'text/plain', 'WWW-Authenticate': 'Basic realm="Bark"' },
})

// New devices may register only until REGISTER_UNTIL, and that moment must be
// close, so the window cannot be left open by accident.
export function isRegistrationOpen(env, now) {
    const until = Date.parse(String(env.REGISTER_UNTIL || ''))
    if (Number.isNaN(until)) { return false }
    return now < until && until - now <= MAX_REGISTER_WINDOW_MS
}

function allowedLinkHosts(env) {
    return String(env.ALLOWED_LINK_HOSTS || '')
        .split(',')
        .map((host) => host.trim().toLowerCase())
        .filter(Boolean)
}

function isAllowedLink(value, hosts) {
    if (typeof value !== 'string') { return false }
    let link
    try {
        link = new URL(value)
    } catch (error) {
        return false
    }
    return link.protocol === 'https:' &&
        link.username === '' &&
        link.password === '' &&
        link.port === '' &&
        hosts.includes(link.hostname.toLowerCase())
}

function isSmallInteger(value, max) {
    const number = typeof value === 'string' && /^\d{1,9}$/.test(value) ? Number(value) : value
    return Number.isInteger(number) && number >= 0 && number <= max
}

// Describes what is wrong with one field, or returns undefined when it is fine.
function fieldProblem(name, value, hosts) {
    if (Object.hasOwn(TEXT_LIMITS, name)) {
        if (typeof value !== 'string') { return 'must be text' }
        if (value.length > TEXT_LIMITS[name]) { return 'is too long' }
        if (LINK_IN_TEXT.test(value)) { return 'must not contain a link' }
        return undefined
    }
    if (LINK_FIELDS.includes(name)) {
        return isAllowedLink(value, hosts) ? undefined : 'must be an https link to a host in ALLOWED_LINK_HOSTS'
    }
    switch (name) {
        case 'device_key':
            return typeof value === 'string' && DEVICE_KEY.test(value) ? undefined : 'is not a device key'
        case 'device_keys':
            if (!Array.isArray(value) || value.length < 1 || value.length > MAX_BATCH_DEVICES) {
                return `must be a list of 1 to ${MAX_BATCH_DEVICES} device keys`
            }
            return value.every((key) => typeof key === 'string' && DEVICE_KEY.test(key)) ? undefined : 'contains an invalid device key'
        case 'sound':
        case 'id':
            return typeof value === 'string' && SAFE_TOKEN.test(value) ? undefined : 'has invalid characters'
        case 'level':
            return ALLOWED_LEVELS.includes(value) ? undefined : `must be one of ${ALLOWED_LEVELS.join(', ')}`
        case 'badge':
            return isSmallInteger(value, 99) ? undefined : 'must be a number from 0 to 99'
        case 'ttl':
            return isSmallInteger(value, 31536000) ? undefined : 'must be a number of seconds'
        case 'isarchive':
            return ['0', '1', 0, 1].includes(value) ? undefined : 'must be 0 or 1'
        default:
            return 'is not allowed'
    }
}

// Reads a push request and checks it field by field. Anything the list above
// does not know is refused, so a new upstream feature stays off until it is
// reviewed and added here.
async function readPush(request, env) {
    if (!(request.headers.get('content-type') || '').toLowerCase().includes('application/json')) {
        return { response: json(415, 'push must be sent as application/json') }
    }

    const text = await request.text()
    if (new TextEncoder().encode(text).length > MAX_PUSH_BYTES) {
        return { response: json(413, 'push is too large') }
    }

    let raw
    try {
        raw = JSON.parse(text)
    } catch (error) {
        return { response: json(400, 'push is not valid JSON') }
    }
    if (raw === null || typeof raw !== 'object' || Array.isArray(raw)) {
        return { response: json(400, 'push must be a JSON object') }
    }

    const hosts = allowedLinkHosts(env)
    const push = Object.create(null)
    for (const [key, value] of Object.entries(raw)) {
        const name = key.toLowerCase()
        const problem = Object.hasOwn(push, name) ? 'is given twice' : fieldProblem(name, value, hosts)
        if (problem) {
            return { response: json(400, `field "${name.slice(0, 40)}" ${problem}`) }
        }
        push[name] = value
    }

    if (push.device_key === undefined && push.device_keys === undefined) {
        return { response: json(400, 'device key is empty') }
    }

    return { push }
}

// Decides what happens to a request. Returns { response } to answer it here,
// or { request, env } to hand a cleaned request to the upstream handler.
export async function applySecurity(request, env, now = Date.now()) {
    const config = readConfig(env)
    if (!config) {
        return { response: json(503, 'server is not configured: set the PATH_SECRET and BASIC_AUTH secrets') }
    }

    const url = new URL(request.url)
    const segments = url.pathname.split('/')
    if (!constantTimeEqual(segments[1] || '', config.pathSecret)) {
        return { response: notFound() }
    }

    const route = '/' + segments.slice(2).join('/')
    const method = request.method
    const upstreamEnv = {
        ...env,
        ROOT_PATH: '/',
        ALLOW_NEW_DEVICE: isRegistrationOpen(env, now) ? 'true' : 'false',
    }
    const forward = (path, source = request) => {
        const target = new URL(url)
        target.pathname = path
        return { request: new Request(target, source), env: upstreamEnv }
    }

    // Called by the Bark app, which cannot send credentials. The secret path
    // is what protects these.
    if (method === 'GET' && (route === '/ping' || route === '/healthz')) {
        return forward(route)
    }
    if ((method === 'GET' || method === 'POST') && route === '/register') {
        return forward(route)
    }
    if (method === 'GET' && /^\/register\/[A-Za-z0-9]{1,64}$/.test(route)) {
        return forward(route)
    }

    // Called by the owner and the sender, which hold the credentials.
    if (method === 'GET' && route === '/info') {
        return isAuthorized(request, config.basicAuth) ? forward(route) : { response: unauthorized() }
    }
    if (method === 'POST' && route === '/push') {
        if (!isAuthorized(request, config.basicAuth)) {
            return { response: unauthorized() }
        }

        const checked = await readPush(request, env)
        if (checked.response) {
            return checked
        }
        return forward(route, {
            method: 'POST',
            headers: {
                'content-type': 'application/json',
                authorization: request.headers.get('authorization'),
            },
            body: JSON.stringify(checked.push),
        })
    }

    return { response: notFound() }
}
