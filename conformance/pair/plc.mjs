// The real PLC directory server (@did-plc/server) with an in-memory database,
// as packages/dev-env runs it. Unlike perf/plcstub it verifies signatures,
// prev links, DID derivation and its own rate limits, so an operation that
// either server under test builds wrongly is refused here as it would be by
// plc.directory.
//
// pair.sh copies this file into packages/dev-env of the reference checkout,
// which is where its imports resolve from.
import { validateOperationLog } from '@did-plc/lib'
import * as plc from '@did-plc/server'
import express from 'express'

const port = Number(process.env.PLC_PORT ?? 2582)
const server = plc.PlcServer.create({ db: plc.Database.mock() })

const app = express()
// The published server renders keys in older per-curve formats. plc.directory
// renders Multikeys, so do as dev-env does and serve documents in that form.
app.get('/:did', async (req, res, next) => {
  try {
    const { did } = req.params
    const log = await server.ctx.db.opsForDid(did)
    const data = log.length && (await validateOperationLog(did, log))
    if (!data) return next()
    res.type('application/did+ld+json').send(
      JSON.stringify({
        '@context': [
          'https://www.w3.org/ns/did/v1',
          'https://w3id.org/security/multikey/v1',
        ],
        id: data.did,
        alsoKnownAs: data.alsoKnownAs,
        verificationMethod: Object.entries(data.verificationMethods).map(
          ([id, didKey]) => ({
            id: `${data.did}#${id}`,
            type: 'Multikey',
            controller: data.did,
            publicKeyMultibase: didKey.slice('did:key:'.length),
          }),
        ),
        service: Object.entries(data.services).map(([id, service]) => ({
          id: `#${id}`,
          type: service.type,
          serviceEndpoint: service.endpoint,
        })),
      }),
    )
  } catch (err) {
    next(err)
  }
})
app.use(server.app)
app.listen(port, () => console.log(`plc listening on ${port}`))
