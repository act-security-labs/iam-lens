import type { EvaluationResult } from '@actsecurity/iam-simulate'
import { describe, expect, it } from 'vitest'
import { testStore } from '../collect/inMemoryClient.js'
import { saveRole } from '../utils/testUtils.js'
import { executeWhoCan } from '../whoCan/WhoCanWorker.js'
import {
  simulateAnonymousRequest,
  simulateExternalResourceRequest,
  simulateRequest
} from './simulate.js'

const ownerAccount = '111111111111'
const otherAccount = '222222222222'
const bucketName = 'reports-bucket'
const bucketArn = `arn:aws:s3:::${bucketName}`
const accessPointArn = `arn:aws:s3:us-east-1:${ownerAccount}:accesspoint/reports`
const objectArn = `${accessPointArn}/object/2026/report.csv`

type Statement = Record<string, unknown>

const allowBucket: Statement = {
  Effect: 'Allow',
  Principal: '*',
  Action: 's3:*',
  Resource: [bucketArn, `${bucketArn}/*`]
}
const denyBucket: Statement = { ...allowBucket, Sid: 'DenyBucket', Effect: 'Deny' }

function delegateTo(condition: Record<string, string>): Statement {
  return { ...allowBucket, Condition: { StringEquals: condition } }
}

interface Scenario {
  bucketStatements?: Statement[]
  principalAccount?: string
  bucketAccount?: string
  bucketCollected?: boolean
  networkOrigin?: string | null
  accessPointStatements?: Statement[]
}

/**
 * Collect a role that may use all of S3, and an access point that lets everyone in.
 */
async function collectScenario({
  networkOrigin = 'Internet',
  bucketStatements,
  principalAccount = otherAccount,
  bucketAccount = ownerAccount,
  bucketCollected = true,
  accessPointStatements = [
    {
      Effect: 'Allow',
      Principal: '*',
      Action: 's3:*',
      Resource: [accessPointArn, `${accessPointArn}/object/*`]
    }
  ]
}: Scenario) {
  const { store, client } = testStore()
  const principal = `arn:aws:iam::${principalAccount}:role/reader`
  await saveRole(store, {
    arn: principal,
    inlinePolicies: [
      {
        PolicyName: 'read',
        PolicyDocument: {
          Version: '2012-10-17',
          Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: '*' }]
        }
      }
    ]
  })
  await store.saveResourceMetadata(ownerAccount, accessPointArn, 'metadata', {
    name: 'reports',
    bucket: bucketName,
    bucketAccount,
    networkOrigin
  })
  await store.saveResourceMetadata(ownerAccount, accessPointArn, 'policy', {
    Version: '2012-10-17',
    Statement: accessPointStatements
  })
  if (bucketCollected) {
    await store.saveIndex('buckets-to-accounts', { [bucketName]: { accountId: bucketAccount } }, '')
  }
  if (bucketStatements) {
    await store.saveResourceMetadata(bucketAccount, bucketArn, 'policy', {
      Version: '2012-10-17',
      Statement: bucketStatements
    })
  }
  return { client, principal }
}

async function simulate(
  scenario: Scenario,
  {
    action = 's3:GetObject',
    resourceArn = objectArn,
    simulationMode = 'Strict'
  }: { action?: string; resourceArn?: string; simulationMode?: 'Strict' | 'Discovery' } = {}
) {
  const { client, principal } = await collectScenario(scenario)
  const { result } = await simulateRequest(
    {
      principal,
      resourceArn,
      resourceAccount: undefined,
      action,
      customContextKeys: {},
      simulationMode
    },
    client
  )
  return result
}

describe('S3 access point requests and the bucket policy', () => {
  it.each<[string, Scenario, EvaluationResult]>([
    ['cross-account without a bucket policy', {}, 'ImplicitlyDenied'],
    ['cross-account with a bucket allow', { bucketStatements: [allowBucket] }, 'Allowed'],
    [
      'cross-account with a bucket deny',
      { bucketStatements: [allowBucket, denyBucket] },
      'ExplicitlyDenied'
    ],
    ['same-account without a bucket policy', { principalAccount: ownerAccount }, 'Allowed'],
    [
      'same-account with a bucket deny',
      { principalAccount: ownerAccount, bucketStatements: [denyBucket] },
      'ExplicitlyDenied'
    ],
    [
      'delegation to the access point account',
      { bucketStatements: [delegateTo({ 's3:DataAccessPointAccount': ownerAccount })] },
      'Allowed'
    ],
    [
      'delegation to another access point account',
      { bucketStatements: [delegateTo({ 's3:DataAccessPointAccount': otherAccount })] },
      'ImplicitlyDenied'
    ],
    [
      'delegation to the access point ARN',
      { bucketStatements: [delegateTo({ 's3:DataAccessPointArn': accessPointArn })] },
      'Allowed'
    ],
    [
      'delegation to VPC access points only',
      { bucketStatements: [delegateTo({ 's3:AccessPointNetworkOrigin': 'VPC' })] },
      'ImplicitlyDenied'
    ],
    [
      'a principal of the bucket account and an access point of another account',
      { bucketAccount: otherAccount },
      'ImplicitlyDenied'
    ],
    [
      'an authorized access point of another account',
      { bucketAccount: otherAccount, bucketStatements: [allowBucket] },
      'Allowed'
    ],
    ['a bucket that was not collected', { bucketCollected: false }, 'Allowed'],
    [
      'an access point deny with a bucket allow',
      {
        accessPointStatements: [
          { Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: `${accessPointArn}/object/*` }
        ],
        bucketStatements: [allowBucket]
      },
      'ExplicitlyDenied'
    ]
  ])('should evaluate %s', async (_, scenario, expected) => {
    // When a principal reads an object through the access point
    const result = await simulate(scenario)

    // Then both the access point policy and the bucket policy decide
    expect(result).toMatchObject({ resultType: 'single', overallResult: expected })
  })

  it('should explain a denial with the bucket policy', async () => {
    // Given a bucket policy that denies the request
    const result = await simulate({ bucketStatements: [allowBucket, denyBucket] })

    // Then the analysis names the bucket policy as the blocking policy
    expect(result).toMatchObject({
      result: {
        analysis: {
          blockedBy: ['resource'],
          resourceAnalysis: {
            result: 'ExplicitlyDenied',
            denyStatements: [{ explain: { identifier: 'DenyBucket' } }]
          }
        }
      }
    })
  })

  it('should evaluate the bucket for a request on the access point itself', async () => {
    const result = await simulate(
      { bucketStatements: [denyBucket] },
      { action: 's3:ListBucket', resourceArn: accessPointArn }
    )

    expect(result).toMatchObject({ overallResult: 'ExplicitlyDenied' })
  })

  it('should ignore the bucket policy for access point management', async () => {
    const result = await simulate(
      { bucketStatements: [denyBucket] },
      { action: 's3:GetAccessPointPolicy', resourceArn: accessPointArn }
    )

    expect(result).toMatchObject({ overallResult: 'Allowed' })
  })

  it('should evaluate each allowed pattern of a wildcard request', async () => {
    // Given an access point that allows two prefixes and a bucket that denies one of them
    const result = await simulate(
      {
        accessPointStatements: ['public', 'private'].map((prefix) => ({
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: `${accessPointArn}/object/${prefix}/*`
        })),
        bucketStatements: [allowBucket, { ...denyBucket, Resource: `${bucketArn}/private/*` }]
      },
      { resourceArn: `${accessPointArn}/object/*` }
    )

    // Then only the prefix that the bucket permits stays allowed
    const resultByPattern = Object.fromEntries(
      result.resultType === 'wildcard'
        ? result.results.map((r) => [r.resourcePattern, r.analysis.result])
        : []
    )
    expect(result).toMatchObject({ overallResult: 'Allowed' })
    expect(resultByPattern).toMatchObject({
      [`${accessPointArn}/object/public/*`]: 'Allowed',
      [`${accessPointArn}/object/private/*`]: 'ExplicitlyDenied'
    })
  })

  it('should return the conditions of both policies in Discovery mode', async () => {
    // Given an access point and a bucket that each depend on an unknown context key
    const result = await simulate(
      {
        accessPointStatements: [
          {
            Effect: 'Allow',
            Principal: '*',
            Action: 's3:GetObject',
            Resource: `${accessPointArn}/object/*`,
            Condition: { StringEquals: { 'aws:SourceVpc': 'vpc-11111111' } }
          }
        ],
        bucketStatements: [delegateTo({ 'aws:SourceVpce': 'vpce-22222222' })]
      },
      { simulationMode: 'Discovery' }
    )

    // Then both conditions must hold
    expect(result).toMatchObject({
      overallResult: 'Allowed',
      result: {
        analysis: {
          conditions: {
            conditionType: 'group',
            operator: 'and',
            conditions: [{ key: 'aws:SourceVpc' }, { key: 'aws:SourceVpce' }]
          }
        }
      }
    })
  })

  it.each<[string, Statement[] | undefined, EvaluationResult]>([
    ['deny', undefined, 'ImplicitlyDenied'],
    ['allow', [allowBucket], 'Allowed']
  ])('should %s an anonymous request like the bucket does', async (_, statements, expected) => {
    const { client } = await collectScenario({ bucketStatements: statements })

    const { result } = await simulateAnonymousRequest(
      {
        resourceArn: objectArn,
        resourceAccount: undefined,
        action: 's3:GetObject',
        customContextKeys: {},
        simulationMode: 'Strict'
      },
      client
    )

    expect(result).toMatchObject({ overallResult: expected })
  })

  it.each<[string, Statement[], string]>([
    ['allowed', [allowBucket], 'allowed'],
    ['denied', [allowBucket, denyBucket], 'denied_single']
  ])('should report %s in whoCan like the bucket does', async (_, bucketStatements, type) => {
    const { client, principal } = await collectScenario({ bucketStatements })

    const result = await executeWhoCan(
      {
        simulationVariant: 'authenticated',
        principal,
        resource: objectArn,
        resourceAccount: ownerAccount,
        action: 's3:GetObject',
        discoveryContextKeyConstraints: undefined,
        collectDenyDetails: true
      },
      client,
      { collectDenyDetails: true, collectGrantDetails: true }
    )

    expect(result.type).toEqual(type)
  })

  describe('network origin in Discovery mode', () => {
    const vpcOnly = { 's3:AccessPointNetworkOrigin': 'VPC' }
    const allowVpcAccessPoint: Statement = {
      Effect: 'Allow',
      Principal: '*',
      Action: 's3:*',
      Resource: `${accessPointArn}/object/*`,
      Condition: { StringEquals: vpcOnly }
    }
    const dependsOnNetworkOrigin = {
      overallResult: 'Allowed',
      result: { analysis: { conditions: { key: 's3:AccessPointNetworkOrigin', values: ['VPC'] } } }
    }

    it('should return a condition when the origin was not collected', async () => {
      const result = await simulate(
        { networkOrigin: null, bucketStatements: [delegateTo(vpcOnly)] },
        { simulationMode: 'Discovery' }
      )

      expect(result).toMatchObject(dependsOnNetworkOrigin)
    })

    it('should decide the condition when the origin was collected', async () => {
      const result = await simulate(
        { networkOrigin: 'Internet', bucketStatements: [delegateTo(vpcOnly)] },
        { simulationMode: 'Discovery' }
      )

      expect(result).toMatchObject({ overallResult: 'ImplicitlyDenied' })
    })

    it('should return a condition for an external access point', async () => {
      const { client, principal } = await collectScenario({})

      const { result } = await simulateExternalResourceRequest(
        {
          principal,
          resourceArn: objectArn,
          resourceAccount: ownerAccount,
          action: 's3:GetObject',
          customContextKeys: {},
          simulationMode: 'Discovery',
          resourcePolicy: { Version: '2012-10-17', Statement: [allowVpcAccessPoint] }
        },
        client
      )

      expect(result).toMatchObject(dependsOnNetworkOrigin)
    })

    it('should treat the origin as absent for a direct bucket request', async () => {
      const result = await simulate(
        { bucketStatements: [delegateTo(vpcOnly)] },
        { simulationMode: 'Discovery', resourceArn: `${bucketArn}/2026/report.csv` }
      )

      expect(result).toMatchObject({ overallResult: 'ImplicitlyDenied' })
    })
  })
})
