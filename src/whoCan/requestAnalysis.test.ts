import type { RequestAnalysis } from '@actsecurity/iam-simulate'
import { describe, expect, it } from 'vitest'
import { convertToDenialDetails, toLightRequestAnalysis } from './requestAnalysis.js'
import type {
  AllowedMixedWildcardWhoCanExecutionResult,
  DeniedSingleWhoCanExecutionResult,
  DeniedWildcardWhoCanExecutionResult,
  WhoCanWorkItem
} from './WhoCanWorker.js'

const simulatedPrincipal = 'arn:aws:sts::111111111111:assumed-role/Reader/session'
const resultPrincipal = 'arn:aws:iam::111111111111:role/Reader'

const workItem: WhoCanWorkItem = {
  simulationVariant: 'authenticated',
  resource: 'arn:aws:s3:::example-bucket/*',
  resourceAccount: '222222222222',
  action: 's3:GetObject',
  principal: simulatedPrincipal,
  resultPrincipal,
  discoveryContextKeyConstraints: undefined,
  collectDenyDetails: true
}

const noStatements = { allowStatements: [], denyStatements: [], unmatchedStatements: [] }

const allowed: RequestAnalysis = {
  result: 'Allowed',
  sameAccount: false,
  identityAnalysis: { result: 'Allowed', ...noStatements }
}

const deniedByIdentity: RequestAnalysis = {
  result: 'ImplicitlyDenied',
  sameAccount: false,
  blockedBy: ['identity'],
  identityAnalysis: { result: 'ImplicitlyDenied', ...noStatements },
  scpAnalysis: { result: 'Allowed', ouAnalysis: [], conditions: { conditionType: 'always' } }
}

const allowedPattern = {
  pattern: 'arn:aws:s3:::example-bucket/public/*',
  resourceType: 'object',
  analysis: allowed
}
const deniedPattern = {
  pattern: 'arn:aws:s3:::example-bucket/private/*',
  resourceType: 'object',
  analysis: deniedByIdentity
}

const deniedSingle: DeniedSingleWhoCanExecutionResult = {
  type: 'denied_single',
  workItem,
  analysis: deniedByIdentity
}
const deniedWildcard: DeniedWildcardWhoCanExecutionResult = {
  type: 'denied_wildcard',
  workItem,
  overallResult: 'ImplicitlyDenied',
  deniedPatterns: [deniedPattern]
}
const allowedMixed: AllowedMixedWildcardWhoCanExecutionResult = {
  type: 'allowed_mixed_wildcard',
  workItem,
  allowed: { principal: resultPrincipal, service: 's3', action: 'GetObject', level: 'read' },
  patterns: [allowedPattern, deniedPattern],
  deniedPatterns: [deniedPattern]
}

const lightDenied = {
  result: 'ImplicitlyDenied',
  sameAccount: false,
  identityAnalysis: { result: 'ImplicitlyDenied' },
  scpAnalysis: { result: 'Allowed' },
  blockedBy: new Set(['identity'])
}
const identityDenial = [{ policyType: 'identity', denialType: 'Implicit', blocking: true }]

describe('toLightRequestAnalysis', () => {
  it('keeps only the result of each policy layer for a single resource', () => {
    //When a denied single-resource result is converted
    const light = toLightRequestAnalysis(deniedSingle)

    //Then statements are dropped and the layer results stay
    expect(light).toEqual({ type: 'single', overallResult: 'ImplicitlyDenied', ...lightDenied })
  })

  it('lists the denied patterns of a denied wildcard request', () => {
    //When a denied wildcard result is converted
    const light = toLightRequestAnalysis(deniedWildcard)

    //Then it has the requested pattern and is not marked as mixed
    expect(light).toEqual({
      type: 'wildcard',
      overallResult: 'ImplicitlyDenied',
      requestedResourcePattern: 'arn:aws:s3:::example-bucket/*',
      patterns: [{ pattern: deniedPattern.pattern, resourceType: 'object', ...lightDenied }]
    })
    expect(light).not.toHaveProperty('mixedResult')
  })

  it('reports a partly denied wildcard request as allowed and mixed, with every pattern', () => {
    //When an allowed wildcard result with a denied pattern is converted
    const light = toLightRequestAnalysis(allowedMixed)

    //Then both the allowed and the denied pattern are listed
    expect(light).toMatchObject({
      type: 'wildcard',
      overallResult: 'Allowed',
      mixedResult: true,
      patterns: [
        { pattern: allowedPattern.pattern, result: 'Allowed' },
        { pattern: deniedPattern.pattern, result: 'ImplicitlyDenied' }
      ]
    })
  })
})

describe('convertToDenialDetails', () => {
  it('explains a denied single resource', () => {
    expect(convertToDenialDetails(deniedSingle)).toEqual({
      type: 'single',
      principal: simulatedPrincipal,
      service: 's3',
      action: 'GetObject',
      details: identityDenial
    })
  })

  it('explains each denied pattern of a denied wildcard request', () => {
    expect(convertToDenialDetails(deniedWildcard)).toEqual({
      type: 'wildcard',
      principal: simulatedPrincipal,
      service: 's3',
      action: 'GetObject',
      deniedResources: [
        { pattern: deniedPattern.pattern, resourceType: 'object', details: identityDenial }
      ]
    })
  })

  it('names the result principal and only the denied patterns when the request is partly allowed', () => {
    expect(convertToDenialDetails(allowedMixed)).toEqual({
      type: 'wildcard',
      principal: resultPrincipal,
      service: 's3',
      action: 'GetObject',
      deniedResources: [
        { pattern: deniedPattern.pattern, resourceType: 'object', details: identityDenial }
      ]
    })
  })
})
