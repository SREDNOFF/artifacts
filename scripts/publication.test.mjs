import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { mkdtemp, rmdir, unlink, writeFile } from 'node:fs/promises'
import { registerHooks, stripTypeScriptTypes } from 'node:module'
import { tmpdir } from 'node:os'
import { extname, join } from 'node:path'
import { after, before, test } from 'node:test'
import { getPlatformProxy } from 'wrangler'

// The Worker bundler resolves extensionless TypeScript imports and loads SQL as text.
const src = new URL('../src/', import.meta.url).href
const hooks = registerHooks({
    resolve(specifier, context, next) {
        if (context.parentURL?.startsWith(src) && specifier.startsWith('.') && !extname(specifier)) {
            return next(specifier + '.ts', context)
        }
        return next(specifier, context)
    },
    load(url, context, next) {
        if (url.startsWith(src) && url.endsWith('.ts')) {
            return { format: 'module', source: stripTypeScriptTypes(readFileSync(new URL(url), 'utf8'), { mode: 'transform' }), shortCircuit: true }
        }
        if (url.startsWith(new URL('../migrations/', import.meta.url).href) && url.endsWith('.sql')) {
            return { format: 'module', source: 'export default ' + JSON.stringify(readFileSync(new URL(url), 'utf8')), shortCircuit: true }
        }
        return next(url, context)
    },
})
const { getArtifact, getContent, getVersion, listInvites, listVersions, publish } = await import('../src/store.ts')
const { ensureSchema } = await import('../src/lib/migrate.ts')
hooks.deregister()

let platform
let directory
let configPath
let env
const owner = { email: 'publisher@example.com', name: 'Test publisher' }
const input = { format: 'markdown', content: '# Before', title: 'Version fixture' }

before(async () => {
    directory = await mkdtemp(join(tmpdir(), 'artifacts-publication-'))
    configPath = join(directory, 'wrangler.json')
    await writeFile(configPath, JSON.stringify({
        name: 'artifacts-publication-test',
        compatibility_date: '2026-10-01',
        d1_databases: [{ binding: 'DB', database_name: 'publication-test', database_id: '00000000-0000-4000-8000-000000000001' }],
        r2_buckets: [{ binding: 'BUCKET', bucket_name: 'publication-test' }],
    }))
    platform = await getPlatformProxy({ configPath, envFiles: [], persist: false, remoteBindings: false })
    env = platform.env
    await ensureSchema(env.DB)
})

after(async () => {
    await platform?.dispose()
    if (configPath) await unlink(configPath)
    if (directory) await rmdir(directory)
})

for (const updating of [false, true]) {
    test(updating ? 'an updated artifact survives a lost D1 acknowledgement' : 'a new artifact survives a lost D1 acknowledgement', async () => {
        const previous = updating ? await publish(env, owner, input) : undefined
        const title = updating ? 'Lost update' : 'Lost create'
        const lost = new Error('D1_ERROR: Network connection lost.')
        let batches = 0
        const uncertain = {
            ...env,
            DB: {
                prepare: env.DB.prepare.bind(env.DB),
                async batch(statements) {
                    await env.DB.batch(statements)
                    batches++
                    throw lost
                },
            },
        }

        await assert.rejects(publish(uncertain, owner, {
            title, artifactId: previous?.artifact.id, format: 'markdown', content: '# Committed', visibility: 'public',
        }), (error) => error === lost)
        const { id } = await env.DB.prepare('SELECT id FROM artifacts WHERE title = ?').bind(title).first()
        const artifact = await getArtifact(env, id)
        assert.equal(artifact.latest_version, updating ? 2 : 1)
        assert.equal(artifact.visibility, 'public')
        assert.equal(await getContent(env, await getVersion(env, id, artifact.latest_version)), '# Committed')
        assert.equal(batches, 1, 'an uncertain commit must not retry')
    })
}

for (const baseVersion of [undefined, 1]) {
    test(baseVersion === undefined ? 'a version key collision cleans up and retries' : 'a version key collision with baseVersion cleans up and conflicts', async () => {
        const { artifact } = await publish(env, owner, input)
        const uploads = []
        const deletions = []
        const competing = {
            ...env,
            BUCKET: {
                async put(key, bytes, options) {
                    const object = await env.BUCKET.put(key, bytes, options)
                    uploads.push(key)
                    if (uploads.length === 1) {
                        // By the time the losing publisher uploads, it has already chosen version 2.
                        await publish(env, owner, { artifactId: artifact.id, format: 'markdown', content: '# Winner' })
                    }
                    return object
                },
                async delete(key) {
                    deletions.push(key)
                    return env.BUCKET.delete(key)
                },
            },
        }
        const attempt = publish(competing, owner, {
            artifactId: artifact.id, format: 'markdown', content: '# Retrying publisher', baseVersion,
        })
        if (baseVersion === undefined) {
            assert.equal((await attempt).version.version, 3)
            assert.equal(uploads.length, 2)
            assert.equal(await getContent(env, await getVersion(env, artifact.id, 3)), '# Retrying publisher')
        } else {
            await assert.rejects(attempt, { code: 'conflict' })
            assert.equal(uploads.length, 1)
            assert.equal(await getVersion(env, artifact.id, 3), null)
        }
        assert.deepEqual(deletions, [uploads[0]])
        assert.equal(await env.BUCKET.head(uploads[0]), null)
        assert.equal(await getContent(env, await getVersion(env, artifact.id, 2)), '# Winner')
    })
}

test('a folder write failure rolls back the version, visibility, invitations and folder', async () => {
    const { artifact } = await publish(env, owner, {
        ...input, visibility: 'invited', invited: ['before@example.com'], folder: 'Before',
    })
    await env.DB.prepare(`CREATE TRIGGER reject_test_folder AFTER UPDATE OF folder ON artifacts
        WHEN NEW.folder = 'Fail folder'
        BEGIN SELECT RAISE(ABORT, 'fixture folder failure'); END`).run()
    try {
        await assert.rejects(publish(env, owner, {
            artifactId: artifact.id, format: 'markdown', content: '# Rejected',
            visibility: 'public', invited: ['after@example.com'], folder: 'Fail folder',
        }), /fixture folder failure/)
    } finally {
        await env.DB.prepare('DROP TRIGGER reject_test_folder').run()
    }
    const current = await getArtifact(env, artifact.id)
    assert.deepEqual([current.latest_version, current.visibility, current.folder], [1, 'invited', 'Before'])
    assert.deepEqual(await listInvites(env, artifact.id), ['before@example.com'])
    const versions = await listVersions(env, artifact.id)
    assert.equal(versions.length, 1)
    assert.equal(await getContent(env, versions[0]), '# Before')
    const objects = await env.BUCKET.list({ prefix: `a/${artifact.id}/` })
    assert.deepEqual(objects.objects.map(({ key }) => key), [versions[0].object_key])
})
