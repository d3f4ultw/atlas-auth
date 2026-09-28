import { createHmac } from 'node:crypto'
import { getRequiredServerSecret } from './server-secret'

const DEV_INGRESS_PEER_HEADER = 'x-atlas-dev-ingress-peer'
const DEV_INGRESS_PEER_PROOF_HEADER = 'x-atlas-dev-ingress-peer-proof'

function createDevIngressPeerProof(peer: string): string {
  return createHmac('sha256', getRequiredServerSecret())
    .update(`atlas-dev-ingress-peer:v1:${peer}`, 'utf8')
    .digest('hex')
}

export default {
  createDevIngressPeerProof,
  DEV_INGRESS_PEER_HEADER,
  DEV_INGRESS_PEER_PROOF_HEADER,
} as const
