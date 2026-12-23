import { describe, expect, it } from 'vitest'
import { IamCollectClient } from '../collect/client.js'
import { testStore } from '../collect/inMemoryClient.js'
import { type WhoCanPrincipalScope } from './whoCan.js'
import { intersectWithPrincipalScope, resolvePrincipalScope } from './principalScope.js'

describe('resolvePrincipalScope', () => {
  it('resolves a collected OAI policy ARN to its resource ARN', async () => {
    const { store, client } = testStore()
    const arn = 'arn:aws:cloudfront::111111111111:origin-access-identity/E123'
    const policyArn = 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E123'
    await store.saveResourceMetadata('111111111111', arn, 'metadata', { arn })
    const index = await store.getIndex('cloudfront-oai-to-accounts', {})
    await store.saveIndex('cloudfront-oai-to-accounts', { E123: '111111111111' }, index.lockId)

    const result = await resolvePrincipalScope(client, { principals: [policyArn] })

    expect(result.principals).toEqual(new Set([arn]))
  })

  it('keeps an OAI policy ARN that was not collected', async () => {
    //Given a scope with an OAI that is not in the collected data
    const { client } = testStore()
    const policyArn = 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E999'

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, { principals: [policyArn] })

    //Then the original ARN should be kept
    expect(result.principals).toEqual(new Set([policyArn]))
  })

  it('resolves every OU path in the scope', async () => {
    //Given a scope with two OU paths
    const accountsByOu: Record<string, string[]> = {
      'ou-one': ['111111111111'],
      'ou-two': ['222222222222']
    }
    const client = {
      getAccountsForOrgPath: async (_orgId: string, pathParts: string[]) => [
        true,
        accountsByOu[pathParts[1]]
      ]
    } as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, {
      ous: ['o-aaa/r-bbb/ou-one', 'o-aaa/r-bbb/ou-two']
    })

    //Then the accounts of both OUs should be included
    expect(result.accounts).toEqual(new Set(['111111111111', '222222222222']))
  })

  it('keeps anonymous selection separate from collected-principal resolution', async () => {
    //Given a scope containing both unsigned access and a collected identity
    const principal = 'arn:aws:iam::111111111111:role/Reader'
    const client = {} as unknown as IamCollectClient

    //When normalizing the scope for collected-principal enumeration
    const result = await resolvePrincipalScope(client, {
      principals: [principal],
      accounts: ['111111111111'],
      anonymous: true
    })

    //Then the boolean does not affect the collected identity or account sets
    expect(result.principals).toEqual(new Set([principal]))
    expect(result.accounts).toEqual(new Set(['111111111111']))
  })
  it('should return only principals when scope has only principals', async () => {
    //Given a scope with only principals
    const scope: WhoCanPrincipalScope = {
      principals: ['arn:aws:iam::111111111111:role/RoleA', 'arn:aws:iam::222222222222:user/UserB']
    }
    const client = {} as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, scope)

    //Then principals should be populated and accounts should be empty
    expect(result.principals).toEqual(
      new Set(['arn:aws:iam::111111111111:role/RoleA', 'arn:aws:iam::222222222222:user/UserB'])
    )
    expect(result.accounts).toEqual(new Set())
  })

  it('should return only accounts when scope has only accounts', async () => {
    //Given a scope with accounts
    const scope: WhoCanPrincipalScope = { accounts: ['111111111111', '222222222222'] }
    const client = {} as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, scope)

    //Then accounts should be populated and principals should be empty
    expect(result.accounts).toEqual(new Set(['111111111111', '222222222222']))
    expect(result.principals).toEqual(new Set())
  })

  it('should resolve OU paths to accounts via client', async () => {
    //Given a scope with an OU path
    const scope: WhoCanPrincipalScope = { ous: ['o-aaa/r-bbb/ou-ccc'] }
    const client = {
      getAccountsForOrgPath: async (orgId: string, pathParts: string[]) => {
        expect(orgId).toBe('o-aaa')
        expect(pathParts).toEqual(['r-bbb', 'ou-ccc'])
        return [true, ['333333333333', '444444444444']]
      }
    } as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, scope)

    //Then accounts should contain the resolved OU accounts
    expect(result.accounts).toEqual(new Set(['333333333333', '444444444444']))
    expect(result.principals).toEqual(new Set())
  })

  it('should correctly split nested OU paths', async () => {
    //Given a scope with a deeply nested OU path
    const scope: WhoCanPrincipalScope = { ous: ['o-aaa/r-bbb/ou-parent/ou-child'] }
    const client = {
      getAccountsForOrgPath: async (orgId: string, pathParts: string[]) => {
        expect(orgId).toBe('o-aaa')
        expect(pathParts).toEqual(['r-bbb', 'ou-parent', 'ou-child'])
        return [true, ['555555555555']]
      }
    } as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, scope)

    //Then accounts should contain the resolved account
    expect(result.accounts).toEqual(new Set(['555555555555']))
  })

  it('should combine all three scope types', async () => {
    //Given a scope with principals, accounts, and OUs
    const scope: WhoCanPrincipalScope = {
      principals: ['arn:aws:iam::111111111111:role/RoleA'],
      accounts: ['222222222222'],
      ous: ['o-aaa/r-bbb/ou-ccc']
    }
    const client = {
      getAccountsForOrgPath: async () => [true, ['333333333333']]
    } as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, scope)

    //Then principals and accounts should be the union of each source
    expect(result.principals).toEqual(new Set(['arn:aws:iam::111111111111:role/RoleA']))
    expect(result.accounts).toEqual(new Set(['222222222222', '333333333333']))
  })

  it('should deduplicate accounts from direct and OU sources', async () => {
    //Given a scope where the same account appears directly and via an OU
    const scope: WhoCanPrincipalScope = {
      accounts: ['111111111111', '111111111111', '222222222222'],
      principals: ['arn:aws:iam::333333333333:role/RoleA', 'arn:aws:iam::333333333333:role/RoleA'],
      ous: ['o-aaa/r-bbb/ou-ccc']
    }
    const client = {
      getAccountsForOrgPath: async () => [true, ['111111111111', '444444444444']]
    } as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, scope)

    //Then accounts and principals should be deduplicated
    expect(result.accounts).toEqual(new Set(['111111111111', '222222222222', '444444444444']))
    expect(result.principals).toEqual(new Set(['arn:aws:iam::333333333333:role/RoleA']))
  })

  it('should keep service principals in the principals set', async () => {
    //Given a scope with a service principal
    const scope: WhoCanPrincipalScope = {
      principals: ['lambda.amazonaws.com']
    }
    const client = {} as unknown as IamCollectClient

    //When we resolve the scope
    const result = await resolvePrincipalScope(client, scope)

    //Then the service principal should be in the principals set with no account extracted
    expect(result.principals).toEqual(new Set(['lambda.amazonaws.com']))
    expect(result.accounts).toEqual(new Set())
  })
})

describe('intersectWithPrincipalScope', () => {
  it('keeps OAIs when their owner is already covered by account enumeration', () => {
    const arn = 'arn:aws:cloudfront::111111111111:origin-access-identity/E123'
    const result = intersectWithPrincipalScope(
      ['111111111111'],
      [arn],
      false,
      new Set(['111111111111']),
      new Set()
    )
    expect(result).toEqual({ accounts: ['111111111111'], principals: [arn] })
  })

  it('keeps an OAI from the scope when its account is already searched', () => {
    //Given a scope that lists an OAI and the account that owns it
    const arn = 'arn:aws:cloudfront::111111111111:origin-access-identity/E123'

    //When we intersect with a resource policy that names the account
    const result = intersectWithPrincipalScope(
      ['111111111111'],
      [],
      false,
      new Set(['111111111111']),
      new Set([arn])
    )

    //Then the OAI should be tested separately, because the account search skips it
    expect(result).toEqual({ accounts: ['111111111111'], principals: [arn] })
  })

  it('keeps a scope principal from any account only when all accounts are checked', () => {
    //Given a scope principal whose account the resource policy does not name
    const scopePrincipals = new Set(['arn:aws:iam::222222222222:role/Reader'])

    //When we intersect with and without checking all accounts
    const all = intersectWithPrincipalScope(['111111111111'], [], true, new Set(), scopePrincipals)
    const named = intersectWithPrincipalScope(
      ['111111111111'],
      [],
      false,
      new Set(),
      scopePrincipals
    )

    //Then it should be kept only when all accounts are checked
    expect(all.principals).toEqual(['arn:aws:iam::222222222222:role/Reader'])
    expect(named.principals).toEqual([])
  })

  it('should use all suggested accounts when allAccountsChecked is true', () => {
    //Given allAccountsChecked is true and suggested accounts
    const scopeAccounts = new Set(['111111111111', '222222222222'])

    //When we intersect
    const result = intersectWithPrincipalScope(['333333333333'], [], true, scopeAccounts, new Set())

    //Then all suggested accounts should be returned
    expect(result.accounts).toEqual(['111111111111', '222222222222'])
  })

  it('should return only the intersection of accounts when allAccountsChecked is false', () => {
    //Given specific resource policy accounts and suggested accounts
    const rpAccounts = ['111111111111', '222222222222', '333333333333']
    const scopeAccounts = new Set(['222222222222', '444444444444'])

    //When we intersect
    const result = intersectWithPrincipalScope(rpAccounts, [], false, scopeAccounts, new Set())

    //Then only the overlapping account should be returned
    expect(result.accounts).toEqual(['222222222222'])
  })

  it('should return empty accounts and principals when account sets are disjoint', () => {
    //Given disjoint account sets and no explicit principals
    const rpAccounts = ['111111111111']
    const scopeAccounts = new Set(['222222222222'])

    //When we intersect
    const result = intersectWithPrincipalScope(rpAccounts, [], false, scopeAccounts, new Set())

    //Then both accounts and principals should be empty
    expect(result.accounts).toEqual([])
    expect(result.principals).toEqual([])
  })

  it('should filter resource policy principals by scope accounts and scope principals', () => {
    //Given resource policy principals and suggested accounts/principals
    const rpPrincipals = [
      'arn:aws:iam::111111111111:role/RoleA',
      'arn:aws:iam::222222222222:role/RoleB',
      'arn:aws:iam::333333333333:role/RoleC'
    ]
    const scopeAccounts = new Set(['222222222222'])
    const scopePrincipals = new Set(['arn:aws:iam::333333333333:role/RoleC'])

    //When we intersect with no accounts in result (disjoint account sets with RP)
    const result = intersectWithPrincipalScope(
      ['444444444444'],
      rpPrincipals,
      false,
      scopeAccounts,
      scopePrincipals
    )

    //Then RoleB's account matches suggested accounts, and RoleC matches suggested principals
    expect(result.accounts).toEqual([])
    expect(result.principals.sort()).toEqual([
      'arn:aws:iam::222222222222:role/RoleB',
      'arn:aws:iam::333333333333:role/RoleC'
    ])
  })

  it('should add scope principals whose account is in resource policy accounts', () => {
    //Given a suggested principal whose account is in resource policy accounts but not in result accounts
    const rpAccounts = ['111111111111']
    const scopeAccounts = new Set(['222222222222'])
    const scopePrincipals = new Set(['arn:aws:iam::111111111111:role/SpecificRole'])

    //When we intersect (accounts are disjoint so result accounts is empty)
    const result = intersectWithPrincipalScope(
      rpAccounts,
      [],
      false,
      scopeAccounts,
      scopePrincipals
    )

    //Then the suggested principal should be in the principals result
    expect(result.accounts).toEqual([])
    expect(result.principals).toEqual(['arn:aws:iam::111111111111:role/SpecificRole'])
  })

  it('should exclude scope principal whose account is already in accounts result', () => {
    //Given a suggested principal whose account is already in the accounts result
    const rpAccounts = ['111111111111']
    const scopeAccounts = new Set(['111111111111'])
    const scopePrincipals = new Set(['arn:aws:iam::111111111111:role/RoleA'])

    //When we intersect (accounts overlap, so 111111111111 is in result accounts)
    const result = intersectWithPrincipalScope(
      rpAccounts,
      [],
      false,
      scopeAccounts,
      scopePrincipals
    )

    //Then the principal should NOT be in principals since its account is already searched
    expect(result.accounts).toEqual(['111111111111'])
    expect(result.principals).toEqual([])
  })

  it('should keep resource-policy principal whose account is in accounts result even if in scopePrincipals', () => {
    //Given a principal that appears in both resourcePolicyPrincipals and scopePrincipals,
    //and its account is already in the accounts result
    const rpAccounts = ['111111111111']
    const rpPrincipals = ['arn:aws:iam::111111111111:role/RoleA']
    const scopeAccounts = new Set(['111111111111'])
    const scopePrincipals = new Set(['arn:aws:iam::111111111111:role/RoleA'])

    //When we intersect (accounts overlap, so 111111111111 is in result accounts)
    const result = intersectWithPrincipalScope(
      rpAccounts,
      rpPrincipals,
      false,
      scopeAccounts,
      scopePrincipals
    )

    //Then the principal appears once in principals
    expect(result.accounts).toEqual(['111111111111'])
    expect(result.principals).toEqual(['arn:aws:iam::111111111111:role/RoleA'])
  })

  it('should keep service principals from resource policy only if in scope principals', () => {
    //Given a service principal in resource policy principals
    const rpPrincipals = ['lambda.amazonaws.com', 'ec2.amazonaws.com']
    const scopePrincipals = new Set(['lambda.amazonaws.com'])

    //When we intersect
    const result = intersectWithPrincipalScope([], rpPrincipals, false, new Set(), scopePrincipals)

    //Then only the matching service principal should be kept
    expect(result.principals).toContain('lambda.amazonaws.com')
    expect(result.principals).not.toContain('ec2.amazonaws.com')
  })

  it('should keep every service principal from resource policy when the scope includes service principals', () => {
    //Given two service principals and a role in resource policy principals, and a scope with only allDiscoveredServicePrincipals
    const rpPrincipals = [
      'logs.amazonaws.com',
      'delivery.logs.amazonaws.com',
      'arn:aws:iam::111111111111:role/RoleA'
    ]

    //When we intersect with allDiscoveredServicePrincipals true
    const result = intersectWithPrincipalScope([], rpPrincipals, false, new Set(), new Set(), true)

    //Then both service principals are kept and the role is not
    expect(result.principals.sort()).toEqual(['delivery.logs.amazonaws.com', 'logs.amazonaws.com'])
  })

  it('should add no service principal for a wildcard resource policy when the scope includes service principals', () => {
    //Given a resource policy that names no principal but allows all accounts
    //When we intersect with allDiscoveredServicePrincipals true
    const result = intersectWithPrincipalScope([], [], true, new Set(), new Set(), true)

    //Then no principal is added
    expect(result.principals).toEqual([])
  })

  it('should keep a service principal once when the scope both lists it and includes service principals', () => {
    //Given a service principal in resource policy principals and in scope principals
    const rpPrincipals = ['lambda.amazonaws.com']
    const scopePrincipals = new Set(['lambda.amazonaws.com'])

    //When we intersect with allDiscoveredServicePrincipals true
    const result = intersectWithPrincipalScope(
      [],
      rpPrincipals,
      false,
      new Set(),
      scopePrincipals,
      true
    )

    //Then the service principal appears once
    expect(result.principals).toEqual(['lambda.amazonaws.com'])
  })

  it('should include service principals from scope when allAccountsChecked is true', () => {
    //Given a service principal in scope principals and allAccountsChecked
    const scopePrincipals = new Set(['lambda.amazonaws.com'])

    //When we intersect with allAccountsChecked true
    const result = intersectWithPrincipalScope([], [], true, new Set(), scopePrincipals)

    //Then the service principal should be included
    expect(result.principals).toEqual(['lambda.amazonaws.com'])
  })

  it('should include service principals from scope when resource policy named them', () => {
    //Given a service principal in both scope and resource policy principals
    const rpPrincipals = ['lambda.amazonaws.com']
    const scopePrincipals = new Set(['lambda.amazonaws.com'])

    //When we intersect
    const result = intersectWithPrincipalScope([], rpPrincipals, false, new Set(), scopePrincipals)

    //Then the service principal should be included
    expect(result.principals).toEqual(['lambda.amazonaws.com'])
  })

  it('should exclude service principals from scope when not in resource policy and allAccountsChecked is false', () => {
    //Given a service principal in scope but NOT in resource policy, and allAccountsChecked is false
    const scopePrincipals = new Set(['lambda.amazonaws.com'])

    //When we intersect with empty resource policy
    const result = intersectWithPrincipalScope([], [], false, new Set(), scopePrincipals)

    //Then the service principal should be excluded
    expect(result.principals).toEqual([])
  })

  it('should deduplicate principals from both sides', () => {
    //Given the same principal appearing in both resource policy and scope
    const rpPrincipals = ['arn:aws:iam::111111111111:role/RoleA']
    const scopeAccounts = new Set<string>()
    const scopePrincipals = new Set(['arn:aws:iam::111111111111:role/RoleA'])

    //When we intersect with allAccountsChecked so the suggested principal qualifies
    const result = intersectWithPrincipalScope(
      ['111111111111'],
      rpPrincipals,
      false,
      scopeAccounts,
      scopePrincipals
    )

    //Then the principal should appear only once
    expect(result.principals).toEqual(['arn:aws:iam::111111111111:role/RoleA'])
  })
})
