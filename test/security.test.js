import assert from 'node:assert/strict'
import test from 'node:test'

import worker from '../main.js'
import { AUTH_HEADER, PATH_SECRET, call, pushInit, secureEnv } from './helpers.js'

const ROOT = '/' + PATH_SECRET
const DAY = 24 * 60 * 60 * 1000

function inDays(days) {
    return new Date(Date.now() + days * DAY).toISOString()
}

async function push(payload, envOverrides = {}) {
    return call(worker, secureEnv(envOverrides), ROOT + '/push', pushInit(payload))
}

// ---------------------------------------------------------------------------
// Fail closed: an unconfigured server must not serve anything.
// ---------------------------------------------------------------------------

test('refuses every request until PATH_SECRET is configured', async () => {
    const env = secureEnv({ PATH_SECRET: undefined })
    const { response } = await call(worker, env, '/ping')

    assert.equal(response.status, 503)
    assert.deepEqual(env.database.calls, [])
})

test('refuses every request when PATH_SECRET is too short to be a secret', async () => {
    const env = secureEnv({ PATH_SECRET: 'short' })
    const { response } = await call(worker, env, '/short/ping')

    assert.equal(response.status, 503)
})

test('refuses every request until BASIC_AUTH is configured', async () => {
    const env = secureEnv({ BASIC_AUTH: undefined })
    const { response } = await call(worker, env, ROOT + '/ping')

    assert.equal(response.status, 503)
})

test('refuses every request when the BASIC_AUTH password is weak', async () => {
    const env = secureEnv({ BASIC_AUTH: 'family:1234' })
    const { response } = await call(worker, env, ROOT + '/ping')

    assert.equal(response.status, 503)
})

test('refuses every request when BASIC_AUTH is not plain ASCII', async () => {
    const env = secureEnv({ BASIC_AUTH: 'family:密码密码密码密码密码密码密码密码密码' })
    const { response } = await call(worker, env, ROOT + '/ping')

    assert.equal(response.status, 503)
})

// ---------------------------------------------------------------------------
// The secret path is enforced, not just an alias.
// ---------------------------------------------------------------------------

test('answers 404 without touching the database for any path outside the secret path', async (t) => {
    const paths = [
        '/',
        '/ping',
        '/healthz',
        '/info',
        '/mcp',
        '/push',
        '/register',
        '/register?devicetoken=aabbccdd',
        '/register/knownDeviceKey',
        '/knownDeviceKey/hello',
        '/' + PATH_SECRET.slice(0, -1) + 'X/ping',
        '/' + PATH_SECRET + 'extra/ping',
    ]

    for (const path of paths) {
        await t.test(path, async () => {
            const env = secureEnv()
            const { response, apnsRequests } = await call(worker, env, path, {
                headers: { authorization: AUTH_HEADER },
            })

            assert.equal(response.status, 404)
            assert.deepEqual(env.database.calls, [])
            assert.equal(apnsRequests.length, 0)
        })
    }
})

test('serves the health check under the secret path', async () => {
    const { response } = await call(worker, secureEnv(), ROOT + '/ping')

    assert.equal(response.status, 200)
    assert.equal((await response.json()).message, 'pong')
})

test('accepts PATH_SECRET written with surrounding slashes', async () => {
    const env = secureEnv({ PATH_SECRET: '/' + PATH_SECRET + '/' })
    const { response } = await call(worker, env, ROOT + '/ping')

    assert.equal(response.status, 200)
})

// ---------------------------------------------------------------------------
// Registration is closed unless a short window is open.
// ---------------------------------------------------------------------------

async function registerNew(envOverrides) {
    const env = secureEnv(envOverrides)
    const { response } = await call(worker, env, ROOT + '/register?devicetoken=1234abcd')
    return { response, env }
}

async function assertRegistrationClosed({ response, env }) {
    assert.equal(response.status, 500)
    assert.match((await response.json()).message, /register disabled/)
    assert.equal(env.database.devices.size, 1)
}

test('rejects new device registration when no window is configured', async () => {
    await assertRegistrationClosed(await registerNew({}))
})

test('accepts new device registration inside the window', async () => {
    const { response, env } = await registerNew({ REGISTER_UNTIL: inDays(1) })

    assert.equal(response.status, 200)
    const body = await response.json()
    assert.equal(body.data.device_token, '1234abcd')
    assert.equal(env.database.devices.get(body.data.key), '1234abcd')
})

test('rejects new device registration after the window has passed', async () => {
    await assertRegistrationClosed(await registerNew({ REGISTER_UNTIL: inDays(-1) }))
})

test('rejects a window more than 7 days ahead so it cannot be left open', async () => {
    await assertRegistrationClosed(await registerNew({ REGISTER_UNTIL: inDays(30) }))
})

test('rejects new device registration when the window is not a date', async () => {
    await assertRegistrationClosed(await registerNew({ REGISTER_UNTIL: 'true' }))
})

test('ignores the legacy ALLOW_NEW_DEVICE switch', async () => {
    await assertRegistrationClosed(await registerNew({ ALLOW_NEW_DEVICE: 'true' }))
})

test('lets an already registered device refresh its token while registration is closed', async () => {
    const env = secureEnv({ database: undefined })
    const { FakeD1Database } = await import('./helpers.js')
    env.database = new FakeD1Database({ refreshDeviceKey: 'aaaa1111' })

    const { response } = await call(
        worker, env, ROOT + '/register?devicetoken=bbbb2222&key=refreshDeviceKey',
    )

    assert.equal(response.status, 200)
    assert.equal(env.database.devices.get('refreshDeviceKey'), 'bbbb2222')
})

test('does not add a row when a known key is sent with extra punctuation', async (t) => {
    const { FakeD1Database } = await import('./helpers.js')

    for (const key of ['punct-DeviceKey', 'punct.DeviceKey', 'punctDeviceKey%20']) {
        await t.test(key, async () => {
            const env = secureEnv({ database: new FakeD1Database({ punctDeviceKey: 'aaaa1111' }) })

            const { response } = await call(
                worker, env, ROOT + '/register?devicetoken=bbbb2222&key=' + key,
            )

            assert.equal(response.status, 400)
            assert.deepEqual([...env.database.devices.keys()], ['punctDeviceKey'])
            assert.equal(env.database.devices.get('punctDeviceKey'), 'aaaa1111')
        })
    }
})

// ---------------------------------------------------------------------------
// Pushing needs credentials and goes through one narrow door.
// ---------------------------------------------------------------------------

test('sends a plain text push with valid credentials', async () => {
    const { response, apnsRequests } = await push({
        device_key: 'knownDeviceKey',
        title: '早上好',
        subtitle: '今天 3°C，小雪',
        body: '出门记得戴帽子',
        group: '早报',
        sound: 'minuet',
        level: 'timeSensitive',
        badge: 1,
        isArchive: '1',
    })

    assert.equal(response.status, 200)
    assert.equal(apnsRequests.length, 1)
    assert.deepEqual(apnsRequests[0].body.aps.alert, {
        title: '早上好',
        subtitle: '今天 3°C，小雪',
        body: '出门记得戴帽子',
    })
    assert.equal(apnsRequests[0].body.level, 'timeSensitive')
    assert.equal(apnsRequests[0].body.isarchive, '1')
    assert.equal(apnsRequests[0].body.badge, '1')
})

test('rejects a push without credentials', async () => {
    const { response, apnsRequests } = await call(
        worker, secureEnv(), ROOT + '/push',
        pushInit({ device_key: 'knownDeviceKey', body: 'hi' }, { authorization: '' }),
    )

    assert.equal(response.status, 401)
    assert.equal(apnsRequests.length, 0)
})

test('rejects a push with the wrong password', async () => {
    const { response, apnsRequests } = await call(
        worker, secureEnv(), ROOT + '/push',
        pushInit(
            { device_key: 'knownDeviceKey', body: 'hi' },
            { authorization: 'Basic ' + btoa('family:wrong-password-0123456789abcdef') },
        ),
    )

    assert.equal(response.status, 401)
    assert.equal(apnsRequests.length, 0)
})

test('does not push from a URL, so a pasted or previewed link cannot send anything', async (t) => {
    const paths = [
        '/knownDeviceKey/hello',
        '/knownDeviceKey/title/hello',
        '/knownDeviceKey?body=hello',
        '/push?device_key=knownDeviceKey&body=hello',
    ]

    for (const path of paths) {
        await t.test(path, async () => {
            const { response, apnsRequests } = await call(worker, secureEnv(), ROOT + path, {
                headers: { authorization: AUTH_HEADER },
            })

            assert.equal(response.status, 404)
            assert.equal(apnsRequests.length, 0)
        })
    }
})

test('rejects a push that is not JSON', async () => {
    const { response, apnsRequests } = await call(worker, secureEnv(), ROOT + '/push', {
        method: 'POST',
        headers: {
            'content-type': 'application/x-www-form-urlencoded',
            authorization: AUTH_HEADER,
        },
        body: 'device_key=knownDeviceKey&body=hello',
    })

    assert.equal(response.status, 415)
    assert.equal(apnsRequests.length, 0)
})

test('rejects a push body that is not a JSON object', async (t) => {
    for (const payload of ['not json', '[]', '"text"', 'null']) {
        await t.test(payload, async () => {
            const { response, apnsRequests } = await push(payload)

            assert.equal(response.status, 400)
            assert.equal(apnsRequests.length, 0)
        })
    }
})

test('rejects an oversized push', async () => {
    const { response, apnsRequests } = await push({
        device_key: 'knownDeviceKey',
        body: '长'.repeat(5000),
    })

    assert.equal(response.status, 413)
    assert.equal(apnsRequests.length, 0)
})

test('rejects fields that could carry a link, touch the clipboard or bypass inspection', async (t) => {
    const fields = {
        url: 'https://phish.example/login',
        icon: 'https://phish.example/icon.png',
        image: 'https://phish.example/a.png',
        copy: '123456',
        autoCopy: '1',
        action: 'none',
        markdown: '[bank](https://phish.example)',
        ciphertext: 'AAAA',
        iv: '0123456789abcdef',
        call: '1',
        volume: 10,
        delete: '1',
        somethingNew: 'x',
    }

    for (const [field, value] of Object.entries(fields)) {
        await t.test(field, async () => {
            const { response, apnsRequests } = await push({
                device_key: 'knownDeviceKey',
                body: 'hello',
                [field]: value,
            })

            assert.equal(response.status, 400)
            assert.equal(apnsRequests.length, 0)
        })
    }
})

test('rejects a forbidden field even when its name is written in another case', async () => {
    const { response, apnsRequests } = await push({
        device_key: 'knownDeviceKey',
        body: 'hello',
        URL: 'https://phish.example/login',
    })

    assert.equal(response.status, 400)
    assert.equal(apnsRequests.length, 0)
})

test('rejects field names that exist on every JavaScript object', async (t) => {
    for (const field of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
        await t.test(field, async () => {
            const { response, apnsRequests } = await push(
                `{"device_key":"knownDeviceKey","body":"hello","${field}":"x"}`,
            )

            assert.equal(response.status, 400)
            assert.equal(apnsRequests.length, 0)
        })
    }
})

test('rejects the critical level, which would ring through silent mode', async () => {
    const { response, apnsRequests } = await push({
        device_key: 'knownDeviceKey',
        body: 'hello',
        level: 'critical',
    })

    assert.equal(response.status, 400)
    assert.equal(apnsRequests.length, 0)
})

test('rejects text that contains a link', async (t) => {
    const texts = [
        '点这里 http://phish.example/a',
        '点这里 https://phish.example',
        '打开 www.phish.example 领奖',
        '打开 phish-bank.com 领奖',
        '打开 PHISH.TOP/abc',
        'tel://10086',
    ]

    for (const text of texts) {
        for (const field of ['title', 'subtitle', 'body', 'group']) {
            await t.test(`${field}: ${text}`, async () => {
                const { response, apnsRequests } = await push({
                    device_key: 'knownDeviceKey',
                    body: 'hello',
                    [field]: text,
                })

                assert.equal(response.status, 400)
                assert.equal(apnsRequests.length, 0)
            })
        }
    }
})

test('keeps ordinary text that merely contains dots and numbers', async () => {
    const { response, apnsRequests } = await push({
        device_key: 'knownDeviceKey',
        title: '气温 -3.5°C ~ 4.2°C',
        body: '1. 第一条新闻\n2. 美国 U.S. 股市上涨 1.5%\n3. 版本 v2.3.6 发布',
    })

    assert.equal(response.status, 200)
    assert.equal(apnsRequests.length, 1)
})

test('allows a tap link only to an https host on the allow list', async () => {
    const { response, apnsRequests } = await push(
        { device_key: 'knownDeviceKey', body: 'hello', url: 'https://weather.example/today' },
        { ALLOWED_LINK_HOSTS: 'weather.example, news.example' },
    )

    assert.equal(response.status, 200)
    assert.equal(apnsRequests[0].body.url, 'https://weather.example/today')
})

test('rejects a tap link that only looks like an allowed host', async (t) => {
    const urls = [
        'http://weather.example/today',
        'https://weather.example.evil.test/',
        'https://evil.test/weather.example',
        'https://weather.example@evil.test/',
        'https://user:pass@weather.example/',
        'https://weather.example:8443/',
        'javascript:alert(1)',
        'weather.example',
    ]

    for (const url of urls) {
        await t.test(url, async () => {
            const { response, apnsRequests } = await push(
                { device_key: 'knownDeviceKey', body: 'hello', url },
                { ALLOWED_LINK_HOSTS: 'weather.example' },
            )

            assert.equal(response.status, 400)
            assert.equal(apnsRequests.length, 0)
        })
    }
})

test('rejects a push without a device key', async () => {
    const { response, apnsRequests } = await push({ body: 'hello' })

    assert.equal(response.status, 400)
    assert.equal(apnsRequests.length, 0)
})

test('rejects a malformed device key', async () => {
    const { response, apnsRequests } = await push({ device_key: '../register', body: 'hello' })

    assert.equal(response.status, 400)
    assert.equal(apnsRequests.length, 0)
})

test('sends one batch to several devices', async () => {
    const { response, apnsRequests } = await push({
        device_keys: ['knownDeviceKey', 'knownDeviceKey'],
        body: 'hello',
    })

    assert.equal(response.status, 200)
    assert.equal(apnsRequests.length, 2)
})

test('rejects a batch larger than 10 devices', async () => {
    const { response, apnsRequests } = await push({
        device_keys: Array(11).fill('knownDeviceKey'),
        body: 'hello',
    })

    assert.equal(response.status, 400)
    assert.equal(apnsRequests.length, 0)
})

test('rejects a batch given as a string instead of a list', async () => {
    const { response, apnsRequests } = await push({
        device_keys: 'knownDeviceKey,knownDeviceKey',
        body: 'hello',
    })

    assert.equal(response.status, 400)
    assert.equal(apnsRequests.length, 0)
})

// ---------------------------------------------------------------------------
// Everything else is switched off.
// ---------------------------------------------------------------------------

test('does not expose the MCP endpoint', async (t) => {
    for (const path of ['/mcp', '/mcp/knownDeviceKey']) {
        await t.test(path, async () => {
            const { response } = await call(worker, secureEnv(), ROOT + path, {
                method: 'POST',
                headers: { 'content-type': 'application/json', authorization: AUTH_HEADER },
                body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize' }),
            })

            assert.equal(response.status, 404)
        })
    }
})

test('requires credentials for the device count', async () => {
    const { response } = await call(worker, secureEnv(), ROOT + '/info')

    assert.equal(response.status, 401)
})

test('reports the device count to the owner', async () => {
    const { response } = await call(worker, secureEnv(), ROOT + '/info', {
        headers: { authorization: AUTH_HEADER },
    })

    assert.equal(response.status, 200)
    assert.equal((await response.json()).devices, 1)
})

test('rejects methods the Bark app and the sender never use', async (t) => {
    for (const method of ['PUT', 'DELETE', 'PATCH']) {
        await t.test(method, async () => {
            const { response, apnsRequests } = await call(worker, secureEnv(), ROOT + '/push', {
                method,
                headers: { 'content-type': 'application/json', authorization: AUTH_HEADER },
                body: JSON.stringify({ device_key: 'knownDeviceKey', body: 'hello' }),
            })

            assert.equal(response.status, 404)
            assert.equal(apnsRequests.length, 0)
        })
    }
})
