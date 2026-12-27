import { describe, expect, it } from 'vitest'
import { servicePrincipalActionsToSimulate } from './servicePrincipalsByAction.js'

describe('servicePrincipalActionsToSimulate', () => {
  it('should limit each service principal to the actions that list it', () => {
    //Given two services listed on different actions
    const servicePrincipalsByAction = {
      's3:GetObject': ['cloudfront.amazonaws.com', 'logs.amazonaws.com'],
      's3:PutObject': ['logs.amazonaws.com']
    }

    //When we compute the pairs to simulate
    const result = servicePrincipalActionsToSimulate(
      ['s3:GetObject', 's3:PutObject'],
      servicePrincipalsByAction,
      () => false
    )

    //Then each service has only its own actions
    expect(result.actionsByServicePrincipal).toEqual(
      new Map([
        ['cloudfront.amazonaws.com', new Set(['s3:GetObject'])],
        ['logs.amazonaws.com', new Set(['s3:GetObject', 's3:PutObject'])]
      ])
    )
    expect(result.notServicePrincipals).toEqual([])
  })

  it('should skip the actions a principal is already tested on', () => {
    //Given a listed service that the request already tests on one of its two actions
    const isAlreadyTested = (principal: string, action: string) =>
      principal === 'cloudfront.amazonaws.com' && action === 's3:GetObject'

    //When we compute the pairs to simulate
    const result = servicePrincipalActionsToSimulate(
      ['s3:GetObject', 's3:PutObject'],
      {
        's3:GetObject': ['cloudfront.amazonaws.com'],
        's3:PutObject': ['cloudfront.amazonaws.com']
      },
      isAlreadyTested
    )

    //Then only the other action is left
    expect(result.actionsByServicePrincipal).toEqual(
      new Map([['cloudfront.amazonaws.com', new Set(['s3:PutObject'])]])
    )
  })

  it('should match action names case-insensitively and keep the requested spelling', () => {
    //Given two spellings of one action that list the same service
    const servicePrincipalsByAction = {
      's3:getobject': ['logs.amazonaws.com'],
      'S3:GetObject': ['logs.amazonaws.com']
    }

    //When we compute the pairs to simulate
    const result = servicePrincipalActionsToSimulate(
      ['s3:GetObject'],
      servicePrincipalsByAction,
      () => false
    )

    //Then the pair appears once, spelled as the request spells it
    expect(result.actionsByServicePrincipal).toEqual(
      new Map([['logs.amazonaws.com', new Set(['s3:GetObject'])]])
    )
  })

  it('should ignore an action that is not requested', () => {
    //Given entries only for an action the request does not ask about
    //When we compute the pairs to simulate
    const result = servicePrincipalActionsToSimulate(
      ['s3:GetObject'],
      { 's3:DeleteObject': ['logs.amazonaws.com', 'not-a-service'] },
      () => false
    )

    //Then nothing is added or reported
    expect(result.actionsByServicePrincipal).toEqual(new Map())
    expect(result.notServicePrincipals).toEqual([])
  })

  it('should report each entry that is not a service principal once', () => {
    //Given a role ARN and a plain name listed on two actions
    const entries = ['arn:aws:iam::111111111111:role/RoleA', 'not-a-service']

    //When we compute the pairs to simulate
    const result = servicePrincipalActionsToSimulate(
      ['s3:GetObject', 's3:PutObject'],
      { 's3:GetObject': entries, 's3:PutObject': entries },
      () => false
    )

    //Then they are reported and not simulated
    expect(result.actionsByServicePrincipal).toEqual(new Map())
    expect(result.notServicePrincipals).toEqual(entries)
  })
})
