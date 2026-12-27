import { createStorageClient, type TopLevelConfig } from '@actsecurity/iam-collect'
import { mkdtempSync, rmSync } from 'fs'
import { tmpdir } from 'os'
import { join } from 'path'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { getCollectClient } from '../collect/collect.js'
import { simulateRequest } from '../simulate/simulate.js'
import { whoCan } from './whoCan.js'

const account = '100000000001'
const otherAccount = '200000000001'
const byPath = 'ssm:GetParametersByPath'
const parameterArn = (name: string) => `arn:aws:ssm:us-east-1:${account}:parameter${name}`
const password = parameterArn('/db/password')
const taggedChild = parameterArn('/tagged/child')

const statement = (Effect: string, names: string[], Condition?: object) => ({
  Effect,
  Action: [byPath, 'ssm:GetParameter'],
  Resource: names.map((name) => (name === '*' ? name : parameterArn(name))),
  ...(Condition && { Condition })
})
const prodTag = { StringEquals: { 'aws:ResourceTag/env': 'prod' } }

const roles: Record<string, { account?: string; statements: object[] }> = {
  DeniedOnPrefix: { statements: [statement('Allow', ['*']), statement('Deny', ['/db*'])] },
  OnePath: { statements: [statement('Allow', ['/db/'])] },
  OwnArnOnly: { statements: [statement('Allow', ['/db/password'])] },
  EveryPathDenied: {
    statements: [statement('Allow', ['*']), statement('Deny', ['/', '/db', '/db/'])]
  },
  ByTag: { statements: [statement('Allow', ['*'], prodTag)] },
  ByConditions: {
    statements: [
      statement('Allow', ['/'], { IpAddress: { 'aws:SourceIp': '10.0.0.0/8' } }),
      statement('Allow', ['/db'], { StringEquals: { 'aws:SourceVpc': 'vpc-1' } })
    ]
  },
  OtherAccount: { account: otherAccount, statements: [statement('Allow', ['*'])] }
}
const roleArn = (name: string) => `arn:aws:iam::${roles[name].account ?? account}:role/${name}`

let path: string
let configs: TopLevelConfig[]

beforeAll(async () => {
  path = mkdtempSync(join(tmpdir(), 'iam-lens-authorized-resources-'))
  configs = [{ iamCollectVersion: '0.0.0', storage: { type: 'file', path } }]
  const store = createStorageClient(configs, 'aws', false)
  for (const [name, role] of Object.entries(roles)) {
    const roleAccount = role.account ?? account
    await store.saveResourceMetadata(roleAccount, roleArn(name), 'metadata', {
      arn: roleArn(name),
      name
    })
    await store.saveResourceMetadata(roleAccount, roleArn(name), 'inline-policies', [
      {
        PolicyName: 'read',
        PolicyDocument: { Version: '2012-10-17', Statement: role.statements }
      }
    ])
  }
  for (const [arn, tags] of [
    [password, { env: 'prod' }],
    [parameterArn('/tagged'), { env: 'prod' }],
    [taggedChild, {}]
  ] as const) {
    await store.saveResourceMetadata(account, arn, 'metadata', { arn })
    await store.saveResourceMetadata(account, arn, 'tags', tags)
  }
  // An open resource policy on the parameter must not grant access to the paths above it.
  await store.saveResourceMetadata(account, password, 'policy', {
    Version: '2012-10-17',
    Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }]
  })
})

afterAll(() => rmSync(path, { recursive: true, force: true }))

/**
 * Run whoCan for one action and group the reported paths by role.
 *
 * @param resource the parameter ARN
 * @param action the action to check
 * @param workerThreads the number of worker threads
 * @returns the reported patterns by role name, and the paths of each denial by role name
 */
async function readersOf(resource: string, action: string, workerThreads: number) {
  const { allowed, denyDetails } = await whoCan(configs, 'aws', {
    resource,
    actions: [action],
    workerThreads,
    ignorePrincipalIndex: true,
    principalScope: { principals: Object.keys(roles).map(roleArn), anonymous: true },
    denyDetailsCallback: () => true
  })
  const nameOf = (principal: string) => principal.split('/').at(-1)!
  const pathOf = (pattern: string) => pattern.replace(parameterArn(''), '')
  return {
    allowed: Object.fromEntries(
      allowed.map((access) => [
        nameOf(access.principal),
        access.allowedPatterns?.map(({ pattern }) => pathOf(pattern))
      ])
    ),
    denied: Object.fromEntries(
      (denyDetails ?? []).map((detail) => [
        nameOf(detail.principal),
        detail.type === 'wildcard'
          ? detail.deniedResources.map(({ pattern }) => pathOf(pattern))
          : undefined
      ])
    )
  }
}

describe.each([0, 1])('whoCan on SSM parameters with %i worker threads', (workerThreads) => {
  it('reports the paths that let a principal read a parameter by path', async () => {
    //Given a tagged parameter below /db with an open resource policy
    //When checking who can read it by path
    const { allowed, denied } = await readersOf(password, byPath, workerThreads)

    //Then each reader is reported with the path that grants access
    expect(allowed).toEqual({
      DeniedOnPrefix: ['/'],
      OnePath: ['/db/'],
      ByConditions: ['/', '/db']
    })
    //And only principals without access are denied, on every path
    const everyPath = ['/', '/db', '/db/']
    expect(denied).toEqual({
      OwnArnOnly: everyPath,
      EveryPathDenied: everyPath,
      ByTag: everyPath,
      OtherAccount: everyPath,
      anonymous: everyPath
    })
  })

  it('uses the tags of a parameter that exists at a path', async () => {
    //Given an untagged parameter below a tagged parameter
    //When checking who can read it by path
    const { allowed } = await readersOf(taggedChild, byPath, workerThreads)

    //Then the tag of the path grants access
    expect(allowed.ByTag).toEqual(['/tagged'])
  })

  it('evaluates other actions on the parameter itself', async () => {
    //When checking who can read the parameter directly
    const { allowed } = await readersOf(taggedChild, 'ssm:GetParameter', workerThreads)

    //Then a role allowed only on another parameter's paths has no access
    expect(Object.keys(allowed).sort()).toEqual(['DeniedOnPrefix', 'EveryPathDenied'])
    expect(allowed.DeniedOnPrefix).toBeUndefined()
  })
})

it('simulate evaluates the exact ARN', async () => {
  //Given a role allowed on /db/ only
  const client = await getCollectClient(configs, 'aws')

  //When simulating the call on the parameter's own ARN
  const { result } = await simulateRequest(
    {
      principal: roleArn('OnePath'),
      action: byPath,
      resourceArn: taggedChild,
      resourceAccount: account,
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    client
  )

  //Then no path is considered
  expect(result).toMatchObject({ resultType: 'single', overallResult: 'ImplicitlyDenied' })
})
