import { describe, expect, it, vi } from 'vitest'
import { IamCollectClient } from '../collect/client.js'
import { testStore } from '../collect/inMemoryClient.js'
import {
  type AccountsToCheck,
  accountsToCheckBasedOnResourcePolicy,
  uniqueAccountsToCheck
} from './whoCan.js'

const noPrincipalResolutionClient = {
  resolvePrincipalArn: async () => undefined
} as unknown as IamCollectClient

describe('anonymous candidate statements', () => {
  const cases = [
    { name: 'plain wildcard', principal: { Principal: '*' }, candidate: true },
    { name: 'AWS wildcard', principal: { Principal: { AWS: '*' } }, candidate: true },
    {
      name: 'mixed wildcard array',
      principal: { Principal: { AWS: ['*', '123456789012'] } },
      candidate: true
    },
    {
      name: 'excluded principal',
      principal: { NotPrincipal: { AWS: '123456789012' } },
      candidate: true
    },
    {
      name: 'specific account',
      principal: { Principal: { AWS: '123456789012' } },
      candidate: false
    },
    {
      name: 'service principal',
      principal: { Principal: { Service: 's3.amazonaws.com' } },
      candidate: false
    },
    {
      name: 'federated principal',
      principal: { Principal: { Federated: 'accounts.google.com' } },
      candidate: false
    },
    {
      name: 'canonical user',
      principal: { Principal: { CanonicalUser: 'example-canonical-user' } },
      candidate: false
    },
    { name: 'missing principal', principal: {}, candidate: false }
  ]
  for (const scenario of cases) {
    for (const effect of ['Allow', 'Deny']) {
      it(`${effect} with ${scenario.name}`, async () => {
        //Given one resource-policy statement
        const policy = {
          Statement: [{ Effect: effect, ...scenario.principal, Action: '*', Resource: '*' }]
        }

        //When discovering possible unsigned-access grants
        const result = await accountsToCheckBasedOnResourcePolicy(
          policy,
          '123456789012',
          noPrincipalResolutionClient
        )

        //Then only an Allow with a potentially anonymous principal is a candidate
        expect(result.checkAnonymous).toBe(effect === 'Allow' && scenario.candidate)
      })
    }
  }
  it('does not check anonymous access without a resource policy', async () => {
    //Given no collected resource policy
    //When preparing the policy-derived search scope
    const result = await accountsToCheckBasedOnResourcePolicy(
      undefined,
      '123456789012',
      noPrincipalResolutionClient
    )
    //Then no unsigned scenario is warranted
    expect(result.checkAnonymous).toBe(false)
  })
})

describe('OAI candidates from resource policies', () => {
  it.each([
    { name: 'wildcard', principal: { Principal: '*' }, enumerates: true },
    {
      name: 'NotPrincipal',
      principal: { NotPrincipal: { AWS: '111111111111' } },
      enumerates: true
    },
    {
      name: 'explicit OAI',
      principal: {
        Principal: { AWS: 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E123' }
      },
      enumerates: false
    },
    {
      name: 'canonical user',
      principal: { Principal: { CanonicalUser: 'a'.repeat(64) } },
      enumerates: false
    }
  ])('selects $name candidates through the policy parser', async ({ principal, enumerates }) => {
    const { store, client } = testStore()
    const arn = 'arn:aws:cloudfront::123456789012:origin-access-identity/E123'
    await store.saveResourceMetadata('123456789012', arn, 'metadata', { arn })
    const index = await store.getIndex('cloudfront-oai-to-accounts', {})
    await store.saveIndex('cloudfront-oai-to-accounts', { E123: '123456789012' }, index.lockId)
    const enumerate = vi.spyOn(client, 'allCloudFrontOriginAccessIdentityArns')
    const policy = {
      Statement: [{ Effect: 'Allow', ...principal, Action: 's3:GetObject', Resource: '*' }]
    }

    const result = await accountsToCheckBasedOnResourcePolicy(policy, '999999999999', client, 'aws')

    expect(enumerate).toHaveBeenCalledTimes(enumerates ? 1 : 0)
    if (enumerates || ('Principal' in principal && 'AWS' in (principal.Principal as object))) {
      expect(result.specificPrincipals).toContain(arn)
    } else {
      expect(result.specificPrincipals).toEqual(['a'.repeat(64)])
    }
  })
})

const accountsToCheckBasedOnResourcePolicyTests: {
  only?: boolean
  name: string
  resourcePolicy: any
  resourceAccountId: string
  expected: Partial<AccountsToCheck>
}[] = [
  {
    name: 'should return all accounts if resource policy allows it',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: 'arn:aws:s3:::my-bucket/*'
        }
      ]
    },
    resourceAccountId: '123456789012',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should pick up a specific account ID principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '111111111111' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['111111111111'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should extract account from root ARN principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: 'arn:aws:iam::222222222222:root' },
          Action: 'sts:AssumeRole',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['222222222222'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should extract account from account number',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '222222222222' },
          Action: 'sts:AssumeRole',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['222222222222'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should pick up organization ID condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalOrgID': ['o-aaaaaaaaaa', 'o-bbbbbbbbbb'] } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: ['o-aaaaaaaaaa', 'o-bbbbbbbbbb'],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should pick up organizational unit paths with ForAnyValue operator',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: {
            'ForAnyValue:StringEquals': { 'aws:PrincipalOrgPaths': ['o-aaa/r-bbb/ou-ccc'] }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: ['o-aaa/r-bbb/ou-ccc'],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- Precedence: multiple narrowing keys in one statement ---
  {
    name: 'precedence: PrincipalAccount wins over PrincipalOrgID in same statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalAccount': '111111111111',
              'aws:PrincipalOrgID': 'o-aaaaaaaaaa'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['111111111111'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'precedence: PrincipalAccount wins over PrincipalOrgPaths in same statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalAccount': '222222222222'
            },
            'ForAnyValue:StringEquals': {
              'aws:PrincipalOrgPaths': ['o-aaa/r-bbb/ou-ccc']
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['222222222222'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'precedence: PrincipalOrgPaths wins over PrincipalOrgID in same statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: {
            'ForAnyValue:StringEquals': {
              'aws:PrincipalOrgPaths': ['o-aaa/r-bbb/ou-ccc']
            },
            StringEquals: {
              'aws:PrincipalOrgID': 'o-aaaaaaaaaa'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: ['o-aaa/r-bbb/ou-ccc'],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should pick up aws:PrincipalAccount condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalAccount': ['444444444444'] } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['444444444444'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should pick up aws:PrincipalAccount with StringLike and literal value',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'kms:*',
          Resource: '*',
          Condition: { StringLike: { 'aws:PrincipalAccount': '333333333333' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['333333333333'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should pick up aws:PrincipalAccount with StringLike and multiple literal values',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalAccount': ['111111111111', '222222222222'] }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['111111111111', '222222222222'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should NOT pick up aws:PrincipalAccount with StringLike when value has wildcard',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: { StringLike: { 'aws:PrincipalAccount': '01815335*' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should NOT narrow when StringLike PrincipalAccount has mixed literal and wildcard values',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalAccount': ['111111111111', '2222*'] }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should NOT pick up aws:PrincipalAccount with StringLike when value has ? wildcard',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: { StringLike: { 'aws:PrincipalAccount': '01815335626?' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should NOT pick up aws:PrincipalAccount with StringLike when value has dynamic variable',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: '*',
          Resource: '*',
          Condition: { StringLike: { 'aws:PrincipalAccount': '${aws:PrincipalAccount}' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- kms:CallerAccount ---
  {
    name: 'should pick up kms:CallerAccount with StringEquals',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'kms:*',
          Resource: '*',
          Condition: { StringEquals: { 'kms:CallerAccount': '555555555555' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['555555555555'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should pick up kms:CallerAccount with StringLike and literal value',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'kms:*',
          Resource: '*',
          Condition: { StringLike: { 'kms:CallerAccount': '555555555555' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['555555555555'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should NOT pick up kms:CallerAccount with StringLike when value has wildcard',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'kms:*',
          Resource: '*',
          Condition: { StringLike: { 'kms:CallerAccount': '55555*' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should NOT pick up kms:CallerAccount with StringLike when value has ? wildcard',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'kms:*',
          Resource: '*',
          Condition: { StringLike: { 'kms:CallerAccount': '55555555555?' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should NOT pick up kms:CallerAccount with StringLike when value has dynamic variable',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'kms:*',
          Resource: '*',
          Condition: { StringLike: { 'kms:CallerAccount': '${aws:PrincipalAccount}' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should NOT narrow kms:CallerAccount StringLike with mixed literal and wildcard values',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'kms:*',
          Resource: '*',
          Condition: {
            StringLike: { 'kms:CallerAccount': ['555555555555', '6666*'] }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'should include service principal as specificPrincipal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Service: 'lambda.amazonaws.com' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '555555555555',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['lambda.amazonaws.com'],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should include full ARN principal as specificPrincipal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: 'arn:aws:iam::666666666666:role/MyRole' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['arn:aws:iam::666666666666:role/MyRole'],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'if there is a NotPrincipal, check all accounts',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          NotPrincipal: { AWS: 'arn:aws:iam::666666666666:role/MyRole' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- aws:PrincipalArn: Exact match operators → specificPrincipals ---
  {
    name: 'PrincipalArn: StringEquals single ARN',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: { 'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/SpecificRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/SpecificRole'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: StringEquals multiple ARNs',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn': [
                'arn:aws:iam::777777777777:role/RoleA',
                'arn:aws:iam::888888888888:user/UserB'
              ]
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: [
        'arn:aws:iam::777777777777:role/RoleA',
        'arn:aws:iam::888888888888:user/UserB'
      ],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: StringEqualsIgnoreCase',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEqualsIgnoreCase: { 'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/MyRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/MyRole'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: Root ARN via StringEquals',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: { 'aws:PrincipalArn': 'arn:aws:iam::777777777777:root' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:root'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- aws:PrincipalArn: Pattern operators without wildcards → specificPrincipals ---
  {
    name: 'PrincipalArn: ArnEquals exact ARN',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnEquals: { 'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/ExactRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/ExactRole'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: ArnLike exact ARN',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/ExactRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/ExactRole'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: StringLike exact ARN',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/ExactRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/ExactRole'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- aws:PrincipalArn: Wildcards with specific account → specificAccounts ---
  {
    name: 'PrincipalArn: ArnLike wildcard resource',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::999999999999:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['999999999999'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: StringLike wildcard resource path',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalArn': 'arn:aws:iam::999999999999:role/Admin*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['999999999999'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: ArnLike ? wildcard',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::999999999999:role/Role?' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['999999999999'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- aws:PrincipalArn: Wildcards in account → allAccounts ---
  {
    name: 'PrincipalArn: ArnLike wildcard account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/MyRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: StringLike full wildcard',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: a wildcard-account path checks all accounts and keeps fixed-account paths',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'secretsmanager:GetSecretValue',
          Resource: '*',
          Condition: {
            StringLike: {
              'aws:PrincipalArn': [
                'arn:aws:iam::*:role/apps/*',
                'arn:aws:iam::123456789012:role/reports/*',
                'arn:aws:iam::123456789012:role/billing/*'
              ]
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      // One entry per path
      specificAccounts: ['123456789012', '123456789012'],
      specificPrincipals: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: exact ARNs are kept next to wildcard-account and fixed-account paths',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'secretsmanager:GetSecretValue',
          Resource: '*',
          Condition: {
            StringLike: {
              'aws:PrincipalArn': [
                'arn:aws:iam::*:role/apps/*',
                'arn:aws:iam::123456789012:role/reports/*',
                'arn:aws:iam::123456789012:role/SecretsReader',
                'arn:aws:iam::123456789012:role/tools/SecretsAdmin'
              ]
            }
          }
        }
      ]
    },
    resourceAccountId: '123456789012',
    expected: {
      allAccounts: true,
      specificAccounts: ['123456789012'],
      specificPrincipals: [
        'arn:aws:iam::123456789012:role/SecretsReader',
        'arn:aws:iam::123456789012:role/tools/SecretsAdmin'
      ],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: a Deny with the same list does not change which accounts are checked',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'secretsmanager:GetSecretValue',
          Resource: '*',
          Condition: {
            StringLike: {
              'aws:PrincipalArn': [
                'arn:aws:iam::123456789012:role/reports/*',
                'arn:aws:iam::123456789012:role/SecretsReader'
              ]
            }
          }
        },
        {
          Effect: 'Deny',
          Principal: { AWS: '*' },
          Action: 'secretsmanager:GetSecretValue',
          Resource: '*',
          Condition: {
            StringNotLike: {
              'aws:PrincipalArn': [
                'arn:aws:iam::123456789012:role/reports/*',
                'arn:aws:iam::123456789012:role/SecretsReader'
              ]
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['123456789012'],
      specificPrincipals: ['arn:aws:iam::123456789012:role/SecretsReader'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: wildcard account still narrows when PrincipalAccount is present',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: {
              'aws:PrincipalArn': 'arn:aws:iam::*:role/ApplicationRole'
            },
            StringEquals: {
              'aws:PrincipalAccount': '123456789012'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['123456789012'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- aws:PrincipalArn: Dynamic variables ---
  {
    name: 'PrincipalArn: dynamic variable with no account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: { 'aws:PrincipalArn': '${aws:PrincipalArn}' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: dynamic variable after specific account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn': 'arn:aws:iam::999999999999:role/${aws:username}'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['999999999999'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: dynamic variable in account portion',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn': 'arn:aws:iam::${aws:PrincipalAccount}:role/MyRole'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: dynamic variable in partition with specific account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:${aws:Partition}:iam::999999999999:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['999999999999'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- aws:PrincipalArn: IfExists (anonymous tracking) ---
  {
    name: 'PrincipalArn: StringEqualsIfExists with specific ARN',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEqualsIfExists: {
              'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/MyRole'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/MyRole'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: ArnLikeIfExists with wildcard resource',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLikeIfExists: { 'aws:PrincipalArn': 'arn:aws:iam::999999999999:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['999999999999'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: ArnLikeIfExists with no extractable narrowing',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLikeIfExists: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- aws:PrincipalArn: Other edge cases ---
  {
    name: 'PrincipalArn: ForAnyValue set operator',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            'ForAnyValue:ArnLike': { 'aws:PrincipalArn': 'arn:aws:iam::888888888888:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['888888888888'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: coexists with PrincipalAccount',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/MyRole',
              'aws:PrincipalAccount': '888888888888'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/MyRole'],
      specificAccounts: ['888888888888'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: mixed exact + wildcard values',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: {
              'aws:PrincipalArn': [
                'arn:aws:iam::777777777777:role/ExactRole',
                'arn:aws:iam::888888888888:role/*'
              ]
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/ExactRole'],
      specificAccounts: ['888888888888'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'PrincipalArn: negative operator ignored',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringNotEquals: { 'aws:PrincipalArn': 'arn:aws:iam::777777777777:role/MyRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: case-insensitive key',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: { 'AWS:PRINCIPALARN': 'arn:aws:iam::777777777777:role/MyRole' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:iam::777777777777:role/MyRole'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- Service-principal-only: Unnamed keys (statement skipped) ---
  {
    name: 'Service-only: aws:SourceAccount StringEquals skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceAccount': '111111111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: aws:SourceOwner StringEquals skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceOwner': '111111111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: aws:SourceOrgID StringEquals skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceOrgID': 'o-abc123' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: aws:SourceOrgPaths ForAnyValue:StringEquals skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            'ForAnyValue:StringEquals': { 'aws:SourceOrgPaths': 'o-abc/r-root/ou-dept' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: case-insensitive key detection',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'AWS:SOURCEACCOUNT': '111111111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: aws:SourceAccount StringLike skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringLike: { 'aws:SourceAccount': '111*' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: aws:SourceOrgID StringLike skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringLike: { 'aws:SourceOrgID': 'o-*' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: aws:SourceOrgPaths ForAnyValue:StringLike skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { 'ForAnyValue:StringLike': { 'aws:SourceOrgPaths': 'o-abc/*' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- Service-only: IfExists does NOT skip ---
  {
    name: 'Service-only: aws:SourceAccount IfExists does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEqualsIfExists: { 'aws:SourceAccount': '111111111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: aws:SourceOrgID IfExists does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEqualsIfExists: { 'aws:SourceOrgID': 'o-abc123' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- Service-only: Negative operators do NOT skip ---
  {
    name: 'Service-only: aws:SourceAccount StringNotEquals does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringNotEquals: { 'aws:SourceAccount': '111111111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: aws:SourceOrgID StringNotEquals does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringNotEquals: { 'aws:SourceOrgID': 'o-abc123' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: aws:SourceAccount StringNotEqualsIgnoreCase does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringNotEqualsIgnoreCase: { 'aws:SourceAccount': '111111111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- Service-only: aws:SourceOrgPaths operator restrictions ---
  {
    name: 'Service-only: aws:SourceOrgPaths ForAllValues:StringEquals does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            'ForAllValues:StringEquals': { 'aws:SourceOrgPaths': 'o-abc/r-root/ou-dept' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: aws:SourceOrgPaths ForAllValues:StringLike does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { 'ForAllValues:StringLike': { 'aws:SourceOrgPaths': 'o-abc/*' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: aws:SourceOrgPaths plain StringEquals does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceOrgPaths': 'o-abc/r-root/ou-dept' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: aws:SourceOrgPaths plain StringLike does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringLike: { 'aws:SourceOrgPaths': 'o-abc/*' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- Service-only: aws:PrincipalIsAWSService ---
  {
    name: 'Service-only: Bool PrincipalIsAWSService true skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { Bool: { 'aws:PrincipalIsAWSService': 'true' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: StringEquals PrincipalIsAWSService true skips statement',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalIsAWSService': 'true' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: Bool PrincipalIsAWSService false does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { Bool: { 'aws:PrincipalIsAWSService': 'false' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: BoolIfExists PrincipalIsAWSService true does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { BoolIfExists: { 'aws:PrincipalIsAWSService': 'true' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: StringNotEquals PrincipalIsAWSService true does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringNotEquals: { 'aws:PrincipalIsAWSService': 'true' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: PrincipalIsAWSService mixed true/false values does NOT skip',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { Bool: { 'aws:PrincipalIsAWSService': ['true', 'false'] } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- Service-only: Named service principal (aws:PrincipalServiceName) ---
  {
    name: 'Service-only: PrincipalServiceName extracts service principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: { 'aws:PrincipalServiceName': 'lambda.amazonaws.com' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['lambda.amazonaws.com'],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: PrincipalServiceName multiple values',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalServiceName': ['lambda.amazonaws.com', 'sns.amazonaws.com']
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['lambda.amazonaws.com', 'sns.amazonaws.com'],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: PrincipalServiceName IfExists does NOT extract',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEqualsIfExists: { 'aws:PrincipalServiceName': 'lambda.amazonaws.com' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: PrincipalServiceName with StringLike does NOT extract',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalServiceName': 'lambda.amazonaws.com' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: PrincipalServiceName with StringNotEquals does NOT extract',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringNotEquals: { 'aws:PrincipalServiceName': 'lambda.amazonaws.com' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: PrincipalServiceName with dynamic value does NOT extract',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: { 'aws:PrincipalServiceName': '${aws:PrincipalTag/service}' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  // --- Service-only: Mixed conditions ---
  {
    name: 'Service-only: unnamed key alongside PrincipalAccount — statement skipped',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:SourceAccount': '111111111111',
              'aws:PrincipalAccount': '222222222222'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: unnamed key alongside named key — named wins (extract)',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:SourceAccount': '111111111111',
              'aws:PrincipalServiceName': 'lambda.amazonaws.com'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['lambda.amazonaws.com'],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- Service-only: Multiple statements ---
  {
    name: 'Service-only: service-only + narrowed wildcard statements',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:PutObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceAccount': '111111111111' } }
        },
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 's3:GetObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalAccount': '333333333333' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['333333333333'],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'Service-only: service-only + unscoped wildcard statements',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:PutObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceAccount': '111111111111' } }
        },
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: true,
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'Service-only: service-only + explicit principal statements',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:PutObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceAccount': '111111111111' } }
        },
        {
          Effect: 'Allow',
          Principal: { AWS: 'arn:aws:iam::444444444444:role/R' },
          Action: 's3:GetObject',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['arn:aws:iam::444444444444:role/R'],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- Session ARN conversion (assumed-role) ---
  {
    name: 'should keep unresolved assumed-role session ARN in Principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: {
            AWS: 'arn:aws:sts::666666666666:assumed-role/MyRole/my-session'
          },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['arn:aws:sts::666666666666:assumed-role/MyRole/my-session'],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should keep unresolved path-containing assumed-role session ARN in Principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: {
            AWS: 'arn:aws:sts::666666666666:assumed-role/path/to/MyRole/my-session'
          },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['arn:aws:sts::666666666666:assumed-role/path/to/MyRole/my-session'],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should keep unresolved assumed-role session ARN in PrincipalArn condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn': 'arn:aws:sts::777777777777:assumed-role/SpecificRole/session-123'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:sts::777777777777:assumed-role/SpecificRole/session-123'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should keep unresolved path-containing assumed-role session ARN in PrincipalArn condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn':
                'arn:aws:sts::777777777777:assumed-role/path/to/SpecificRole/session-123'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: [
        'arn:aws:sts::777777777777:assumed-role/path/to/SpecificRole/session-123'
      ],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should keep unresolved exact assumed-role session ARN under ArnLike PrincipalArn condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: {
              'aws:PrincipalArn': 'arn:aws:sts::777777777777:assumed-role/SpecificRole/session-123'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificPrincipals: ['arn:aws:sts::777777777777:assumed-role/SpecificRole/session-123'],
      specificAccounts: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should pass through non-session ARN unchanged in Principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: {
            AWS: 'arn:aws:iam::666666666666:role/RegularRole'
          },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: ['arn:aws:iam::666666666666:role/RegularRole'],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'should handle mix of session ARN and regular ARN in Principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: {
            AWS: [
              'arn:aws:sts::666666666666:assumed-role/RoleA/session-1',
              'arn:aws:iam::777777777777:role/RoleB'
            ]
          },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [
        'arn:aws:sts::666666666666:assumed-role/RoleA/session-1',
        'arn:aws:iam::777777777777:role/RoleB'
      ],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- Cross-statement composition ---
  {
    name: 'explicit account principal statement + wildcard PrincipalArn statement unions correctly',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '111111111111' },
          Action: 'sts:AssumeRole',
          Condition: {}
        },
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'sts:AssumeRole',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::222222222222:role/deploy/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['111111111111', '222222222222'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'service-only statement skipped + PrincipalArn-narrowed statement narrows correctly',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:PutObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:SourceAccount': '111111111111' } }
        },
        {
          Effect: 'Allow',
          Principal: { AWS: '*' },
          Action: 'sts:AssumeRole',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::333333333333:role/admin-*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      allAccounts: false,
      specificAccounts: ['333333333333'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: true,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },

  // ===== resourceAccountTrustedByPolicy tests =====

  // --- true: open same-account trust ---

  {
    name: 'resourceAccountTrustedByPolicy: true for NotPrincipal Allow',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          NotPrincipal: { AWS: 'arn:aws:iam::999999999999:role/Excluded' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      specificAccounts: [],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: true for wildcard Principal with no conditions',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [{ Effect: 'Allow', Principal: '*', Action: '*', Resource: '*' }]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      specificAccounts: [],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: true for explicit account principal equal to resource account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '000000000000' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['000000000000'],
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: true for wildcard + PrincipalAccount equal to resource account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalAccount': '000000000000' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: ['000000000000'],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: true for wildcard + kms:CallerAccount equal to resource account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 'kms:Decrypt',
          Resource: '*',
          Condition: { StringEquals: { 'kms:CallerAccount': '000000000000' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: ['000000000000'],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: true for wildcard + PrincipalArn narrowing to resource account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::000000000000:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: ['000000000000'],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: true for wildcard + org narrowing (conservative)',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalOrgID': 'o-myorg' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: [],
      specificOrganizations: ['o-myorg'],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: true for wildcard + OU narrowing (conservative)',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            'ForAnyValue:StringEquals': { 'aws:PrincipalOrgPaths': ['o-aaa/r-bbb/ou-ccc'] }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: [],
      specificOrganizationalUnits: ['o-aaa/r-bbb/ou-ccc'],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },

  // --- false: should not trigger bulk same-account search ---

  {
    name: 'resourceAccountTrustedByPolicy: false for explicit account principal of another account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '111111111111' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: ['111111111111'],
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: false for wildcard + PrincipalAccount narrowing to another account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalAccount': '111111111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: ['111111111111'],
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: false for wildcard + PrincipalArn narrowing to another account',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::111111111111:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: ['111111111111'],
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'checkAllFromResourceAccount: false when same-account explicit grant is combined with unrelated wildcard PrincipalArn narrowing',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: '000000000000' },
          Action: '*',
          Resource: '*'
        },
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::111111111111:role/*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: ['000000000000', '111111111111'],
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: false for wildcard + named service-only condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 'sts:AssumeRole',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalServiceName': 'lambda.amazonaws.com' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: [],
      specificPrincipals: ['lambda.amazonaws.com'],
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: false for wildcard + unnamed service-only condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 'sts:AssumeRole',
          Resource: '*',
          Condition: { Bool: { 'aws:PrincipalIsAWSService': 'true' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: [],
      specificPrincipals: [],
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: false for exact same-account role ARN in Principal',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { AWS: 'arn:aws:iam::000000000000:role/SpecificRole' },
          Action: '*',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: [],
      specificPrincipals: ['arn:aws:iam::000000000000:role/SpecificRole'],
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: false for exact same-account ARN in PrincipalArn condition',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: '*',
          Resource: '*',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn': 'arn:aws:iam::000000000000:role/SpecificRole'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: [],
      specificPrincipals: ['arn:aws:iam::000000000000:role/SpecificRole'],
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  {
    name: 'resourceAccountTrustedByPolicy: false for service-only Principal (not wildcard)',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: { Service: 's3.amazonaws.com' },
          Action: 'sts:AssumeRole',
          Resource: '*'
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      specificAccounts: [],
      specificPrincipals: ['s3.amazonaws.com'],
      resourceAccountTrustedByPolicy: false
    }
  },

  // --- negative PrincipalArn operators (should not narrow) ---

  {
    name: 'checkAllFromResourceAccount: true for wildcard + ArnNotLike PrincipalArn (negative operator does not narrow)',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 'sts:AssumeRole',
          Resource: '*',
          Condition: {
            ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::999999999999:role/Blocked' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'checkAllFromResourceAccount: true for wildcard + StringNotEquals PrincipalArn (negative operator does not narrow)',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 'sts:AssumeRole',
          Resource: '*',
          Condition: {
            StringNotEquals: {
              'aws:PrincipalArn': 'arn:aws:iam::000000000000:role/SpecificRole'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'checkAllFromResourceAccount: true for wildcard + StringNotLike PrincipalArn (negative operator does not narrow)',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 'kms:Decrypt',
          Resource: '*',
          Condition: {
            StringNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/Blocked*' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'negative PrincipalArn combined with positive PrincipalAccount narrows to the account only',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 'sts:AssumeRole',
          Resource: '*',
          Condition: {
            ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::111111111111:role/Blocked' },
            StringEquals: { 'aws:PrincipalAccount': '111111111111' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificAccounts: ['111111111111'],
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }
  },
  // --- Narrowing operators and dynamic values ---
  {
    name: 'org narrowing: negative operator does not narrow',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: { StringNotEquals: { 'aws:PrincipalOrgID': 'o-111111' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'org narrowing: dynamic value does not narrow',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalOrgID': '${aws:ResourceOrgID}' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'OU narrowing: negative operator does not narrow',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: {
            'ForAllValues:StringNotEquals': {
              'aws:PrincipalOrgPaths': 'o-111111/r-aaaa/ou-aaaa-11111111/'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'OU narrowing: dynamic value does not narrow',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: {
            'ForAnyValue:StringEquals': {
              'aws:PrincipalOrgPaths': 'o-111111/r-aaaa/${aws:PrincipalTag/ou}/'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'account narrowing: every StringEquals value is checked',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalAccount': ['111111111111', '222222222222'] } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: { checkAnonymous: true, specificAccounts: ['111111111111', '222222222222'] }
  },
  {
    name: 'account narrowing: dynamic StringEquals value does not narrow',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: { StringEquals: { 'aws:PrincipalAccount': '${aws:ResourceAccount}' } }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      allAccounts: true,
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: wildcard account still narrows when PrincipalOrgID is present',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/apps/*' },
            StringEquals: { 'aws:PrincipalOrgID': 'o-111111' }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificOrganizations: ['o-111111'],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  },
  {
    name: 'PrincipalArn: wildcard account still narrows when PrincipalOrgPaths is present',
    resourcePolicy: {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:GetObject',
          Resource: '*',
          Condition: {
            StringLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/apps/*' },
            'ForAnyValue:StringEquals': {
              'aws:PrincipalOrgPaths': 'o-111111/r-aaaa/ou-aaaa-11111111'
            }
          }
        }
      ]
    },
    resourceAccountId: '000000000000',
    expected: {
      checkAnonymous: true,
      specificOrganizationalUnits: ['o-111111/r-aaaa/ou-aaaa-11111111'],
      checkAllFromResourceAccount: true,
      resourceAccountTrustedByPolicy: true
    }
  }
]

describe('accountsToCheckBasedOnResourcePolicy', () => {
  it('should resolve session principals from resource policies through the collect client', async () => {
    // Given a resource policy that names an STS session ARN without the IAM role path
    const resourcePolicy = {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: {
            AWS: 'arn:aws:sts::111122223333:assumed-role/ExampleRole/example-session'
          },
          Action: 's3:ListBucket',
          Resource: 'arn:aws:s3:::example-bucket'
        }
      ]
    }
    const resolvedRoleArn = 'arn:aws:iam::111122223333:role/path/to/ExampleRole'
    const client = {
      resolvePrincipalArn: async (principalArn: string) => {
        if (principalArn === 'arn:aws:sts::111122223333:assumed-role/ExampleRole/example-session') {
          return resolvedRoleArn
        }
        return undefined
      }
    } as unknown as IamCollectClient

    // When accountsToCheckBasedOnResourcePolicy derives the specific principals to search
    const result = await accountsToCheckBasedOnResourcePolicy(
      resourcePolicy,
      '999988887777',
      client
    )

    // Then it should use the fully resolved principal ARN so scoped whoCan calls de-duplicate it correctly
    expect(result.specificPrincipals).toEqual([resolvedRoleArn])
  })

  it('should keep unresolved session principal ARN so it is reported as not found later', async () => {
    // Given a resource policy that names an STS session ARN and a client that cannot resolve the role
    const resourcePolicy = {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: {
            AWS: 'arn:aws:sts::111122223333:assumed-role/ExampleRole/example-session'
          },
          Action: 's3:ListBucket',
          Resource: 'arn:aws:s3:::example-bucket'
        }
      ]
    }
    const client = {
      resolvePrincipalArn: async () => undefined
    } as unknown as IamCollectClient

    // When accountsToCheckBasedOnResourcePolicy derives the specific principals to search
    const result = await accountsToCheckBasedOnResourcePolicy(
      resourcePolicy,
      '999988887777',
      client
    )

    // Then it should keep the unresolved session ARN for later principalsNotFound reporting
    expect(result.specificPrincipals).toEqual([
      'arn:aws:sts::111122223333:assumed-role/ExampleRole/example-session'
    ])
  })

  it('should resolve session principals extracted from PrincipalArn conditions through the collect client', async () => {
    // Given a wildcard-principal resource policy narrowed by an exact PrincipalArn session condition
    const resourcePolicy = {
      Version: '2012-10-17',
      Statement: [
        {
          Effect: 'Allow',
          Principal: '*',
          Action: 's3:ListBucket',
          Resource: 'arn:aws:s3:::example-bucket',
          Condition: {
            StringEquals: {
              'aws:PrincipalArn':
                'arn:aws:sts::111122223333:assumed-role/ExampleRole/example-session'
            }
          }
        }
      ]
    }
    const resolvedRoleArn = 'arn:aws:iam::111122223333:role/path/to/ExampleRole'
    const client = {
      resolvePrincipalArn: async (principalArn: string) => {
        if (principalArn === 'arn:aws:sts::111122223333:assumed-role/ExampleRole/example-session') {
          return resolvedRoleArn
        }
        return undefined
      }
    } as unknown as IamCollectClient

    // When accountsToCheckBasedOnResourcePolicy extracts the condition principal scope
    const result = await accountsToCheckBasedOnResourcePolicy(
      resourcePolicy,
      '999988887777',
      client
    )

    // Then it should use the fully resolved principal ARN from the collect client
    expect(result.specificPrincipals).toEqual([resolvedRoleArn])
  })

  for (const test of accountsToCheckBasedOnResourcePolicyTests) {
    const func = test.only ? it.only : it
    func(test.name, async () => {
      // Given a resource policy and account ID
      const { resourcePolicy, resourceAccountId } = test

      // When accountsToCheckBasedOnResourcePolicy is called
      const result = await accountsToCheckBasedOnResourcePolicy(
        resourcePolicy,
        resourceAccountId,
        noPrincipalResolutionClient
      )

      // Then it should return the expected accounts
      const expected = test.expected
      expect(result.allAccounts).toEqual(!!expected.allAccounts)
      expect(result.specificAccounts).toEqual(expected.specificAccounts || [])
      expect(result.specificPrincipals).toEqual(expected.specificPrincipals || [])
      expect(result.specificOrganizations).toEqual(expected.specificOrganizations || [])
      expect(result.specificOrganizationalUnits).toEqual(expected.specificOrganizationalUnits || [])
      expect(result.checkAnonymous).toEqual(!!expected.checkAnonymous)
      expect(result.checkAllFromResourceAccount).toEqual(!!expected.checkAllFromResourceAccount)
      expect(result.resourceAccountTrustedByPolicy).toEqual(
        !!expected.resourceAccountTrustedByPolicy
      )
    })
  }
})

describe('uniqueAccountsToCheck', () => {
  it('should return all accounts when allAccounts is true', async () => {
    // Given accountsToCheck with allAccounts set to true
    const accountsToCheck: AccountsToCheck = {
      allAccounts: true,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }

    // And a client that returns a list of accounts
    const allAccounts = ['11111111111', '222222222222', '333333333333']
    const client = {
      allAccounts: async () => allAccounts
      // ...other stubs
    } as unknown as IamCollectClient

    // When uniqueAccountsToCheck is called
    const result = await uniqueAccountsToCheck(client, accountsToCheck)

    // Then it should return an array with a single entry 'all'
    expect(result.accounts).toEqual(allAccounts)
  })

  it('should return unique accounts from specificAccounts', async () => {
    // Given accountsToCheck with specificAccounts
    const accountsToCheck: AccountsToCheck = {
      allAccounts: false,
      specificAccounts: ['100000000001', '100000000002', '100000000003'],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }

    // And a client that returns which accounts exist
    const client = {
      accountExists: async (accountId: string) => accountId !== '100000000003'
      // ...other stubs
    } as unknown as IamCollectClient

    // When uniqueAccountsToCheck is called
    const result = await uniqueAccountsToCheck(client, accountsToCheck)

    // Then it should return the unique accounts from specificAccounts
    expect(result.accounts).toEqual(['100000000001', '100000000002'])
  })

  it('should return accounts from an OU', async () => {
    // Given accountsToCheck with specificOrganizationalUnits
    const accountsToCheck: AccountsToCheck = {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: ['o-aaa/r-bbb/ou-ccc'],
      checkAnonymous: false,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }

    // And a client that returns accounts for the OU path
    const client = {
      getAccountsForOrgPath: async (orgId: string, ouPath: string[]) => [true, ['111', '222']]
      // ...other stubs
    } as unknown as IamCollectClient

    // When uniqueAccountsToCheck is called
    const result = await uniqueAccountsToCheck(client, accountsToCheck)

    // Then it should return the accounts from the OU
    expect(result.accounts).toEqual(['111', '222'])
    expect(result.organizationalUnitsNotFound).toEqual([])
  })

  it('should return OUs not found', async () => {
    // Given accountsToCheck with specificOrganizationalUnits
    const accountsToCheck: AccountsToCheck = {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: [],
      specificOrganizationalUnits: ['o-aaa/r-bbb/ou-missing'],
      checkAnonymous: false,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }

    // And a client that returns not found for the OU path
    const client = {
      getAccountsForOrgPath: async (orgId: string, ouPath: string[]) => [false, []]
      // ...other stubs
    } as unknown as IamCollectClient

    // When uniqueAccountsToCheck is called
    const result = await uniqueAccountsToCheck(client, accountsToCheck)

    // Then it should return the OU as not found
    expect(result.accounts).toEqual([])
    expect(result.organizationalUnitsNotFound).toEqual(['o-aaa/r-bbb/ou-missing'])
  })

  it('should return accounts from an organization', async () => {
    // Given accountsToCheck with specificOrganizations
    const accountsToCheck: AccountsToCheck = {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: ['o-xyz'],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }

    // And a client that returns accounts for the organization
    const client = {
      getAccountsForOrganization: async (orgId: string) => [true, ['123', '456']]
      // ...other stubs
    } as unknown as IamCollectClient

    // When uniqueAccountsToCheck is called
    const result = await uniqueAccountsToCheck(client, accountsToCheck)

    // Then it should return the accounts from the organization
    expect(result.accounts).toEqual(['123', '456'])
    expect(result.organizationsNotFound).toEqual([])
  })

  it('should return organizations not found', async () => {
    // Given accountsToCheck with specificOrganizations
    const accountsToCheck: AccountsToCheck = {
      allAccounts: false,
      specificAccounts: [],
      specificPrincipals: [],
      specificOrganizations: ['o-missing'],
      specificOrganizationalUnits: [],
      checkAnonymous: false,
      checkAllFromResourceAccount: false,
      resourceAccountTrustedByPolicy: false
    }

    // And a client that returns not found for the organization
    const client = {
      getAccountsForOrganization: async (orgId: string) => [false, []]
      // ...other stubs
    } as unknown as IamCollectClient

    // When uniqueAccountsToCheck is called
    const result = await uniqueAccountsToCheck(client, accountsToCheck)

    // Then it should return the organization as not found
    expect(result.accounts).toEqual([])
    expect(result.organizationsNotFound).toEqual(['o-missing'])
  })
})
