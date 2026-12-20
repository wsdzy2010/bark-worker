import assert from 'node:assert/strict'
import test from 'node:test'

import worker from '../main.js'
import { PATH_SECRET, call, pushInit, secureEnv } from './helpers.js'

// What the Bark app expects from the server, checked through the secured
// entrance. Fields the security layer refuses (url, icon, copy, critical...)
// are covered in security.test.js.

async function push(payload) {
    const { response, apnsRequests } = await call(
        worker, secureEnv(), `/${PATH_SECRET}/push`, pushInit(payload),
    )

    assert.equal(response.status, 200)
    assert.equal(apnsRequests.length, 1)

    return apnsRequests[0].body
}

test('GET /ping remains compatible with the client health check', async () => {
    const { response } = await call(worker, secureEnv(), `/${PATH_SECRET}/ping`)

    assert.equal(response.status, 200)
    const body = await response.json()
    assert.equal(body.code, 200)
    assert.equal(body.message, 'pong')
    assert.equal(typeof body.timestamp, 'number')
})

test('POST /push preserves the current client contract in the APNs payload', async () => {
    const payload = await push({
        device_key: 'knownDeviceKey',
        title: 'Build complete',
        body: 'All checks passed',
        group: 'Codex',
        sound: 'bell',
        level: 'active',
        badge: 1,
    })

    assert.deepEqual(payload.aps.alert, {
        title: 'Build complete',
        body: 'All checks passed',
    })
    assert.equal(payload.aps.sound, 'bell.caf')
    assert.equal(payload.aps['thread-id'], 'Codex')
    assert.equal(payload.group, 'Codex')
    assert.equal(payload.level, 'active')
    assert.equal(payload.badge, '1')
})

test('POST /push preserves badge=0 as a string so Bark can clear the badge', async () => {
    const payload = await push({
        device_key: 'knownDeviceKey',
        title: 'Badge cleared',
        body: 'No unread notifications',
        group: 'Codex',
        badge: 0,
    })

    assert.equal(payload.badge, '0')
})

test('POST /push forwards every allowed interruption level', async (t) => {
    for (const level of ['passive', 'active', 'timeSensitive']) {
        await t.test(level, async () => {
            const payload = await push({
                device_key: 'knownDeviceKey',
                title: `Level: ${level}`,
                body: 'Compatibility check',
                group: 'Codex',
                level,
            })

            assert.equal(payload.level, level)
        })
    }
})
