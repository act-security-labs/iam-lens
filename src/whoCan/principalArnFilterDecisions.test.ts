import { describe, it, expect } from 'vitest'
import {
  buildPrincipalArnFilter,
  iamPatternToRegex,
  principalMatchesFilter,
  type PrincipalArnFilter
} from './principalArnFilter.js'

// ---------------------------------------------------------------------------
// principalMatchesFilter
// ---------------------------------------------------------------------------

interface PrincipalMatchesFilterTest {
  name: string
  only?: true
  allowPatterns: string[]
  denyDerivedAllowEntries?: { actionPatterns: string[]; principalPatterns: string[] }[]
  denyEntries?: { actionPatterns: string[]; principalPatterns: string[] }[]
  exemptAccounts?: string[]
  principal: string
  action: string
  resourceAccount: string
  expectedResult: boolean
}

const principalMatchesFilterTests: PrincipalMatchesFilterTest[] = [
  // --- Allow patterns (existing, now with action) ---
  {
    name: 'principal matches a wildcard allow pattern',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*'],
    principal: 'arn:aws:iam::123456789012:role/deploy/my-app',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  {
    name: 'principal does not match any allow pattern',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*'],
    principal: 'arn:aws:iam::123456789012:role/admin/super-admin',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: false
  },
  {
    name: 'principal matches second of multiple patterns',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*', 'arn:aws:iam::*:role/admin/*'],
    principal: 'arn:aws:iam::123456789012:role/admin/super-admin',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  {
    name: 'empty allow patterns allows all principals',
    allowPatterns: [],
    principal: 'arn:aws:iam::123456789012:role/anything',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  // --- Deny-derived allow entries (from Deny + StringNotLike) ---
  {
    name: 'principal matching deny-derived allow for matching action passes',
    allowPatterns: [],
    denyDerivedAllowEntries: [
      {
        actionPatterns: ['secretsmanager:GetSecretValue'],
        principalPatterns: ['arn:aws:iam::*:role/SecretsReader', 'arn:aws:iam::*:role/SecretsAdmin']
      }
    ],
    principal: 'arn:aws:iam::123456789012:role/SecretsReader',
    action: 'secretsmanager:GetSecretValue',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  {
    name: 'principal NOT matching deny-derived allow for matching action is rejected',
    allowPatterns: [],
    denyDerivedAllowEntries: [
      {
        actionPatterns: ['secretsmanager:GetSecretValue'],
        principalPatterns: ['arn:aws:iam::*:role/SecretsReader', 'arn:aws:iam::*:role/SecretsAdmin']
      }
    ],
    principal: 'arn:aws:iam::123456789012:role/some-other-role',
    action: 'secretsmanager:GetSecretValue',
    resourceAccount: '000000000000',
    expectedResult: false
  },
  {
    name: 'deny-derived allow for non-matching action has no effect',
    allowPatterns: [],
    denyDerivedAllowEntries: [
      {
        actionPatterns: ['secretsmanager:GetSecretValue'],
        principalPatterns: ['arn:aws:iam::*:role/SecretsReader']
      }
    ],
    principal: 'arn:aws:iam::123456789012:role/some-other-role',
    action: 'secretsmanager:DescribeSecret',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  {
    name: 'wildcard action in deny-derived allow matches any action',
    allowPatterns: [],
    denyDerivedAllowEntries: [
      { actionPatterns: ['*'], principalPatterns: ['arn:aws:iam::*:role/SecretsReader'] }
    ],
    principal: 'arn:aws:iam::123456789012:role/some-other-role',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: false
  },
  // --- Deny entries (from Deny + StringLike) ---
  {
    name: 'principal matching deny entry for matching action is rejected',
    allowPatterns: [],
    denyEntries: [
      { actionPatterns: ['s3:GetObject'], principalPatterns: ['arn:aws:iam::*:role/blocked-*'] }
    ],
    principal: 'arn:aws:iam::123456789012:role/blocked-role',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: false
  },
  {
    name: 'principal matching deny entry for non-matching action passes',
    allowPatterns: [],
    denyEntries: [
      { actionPatterns: ['s3:GetObject'], principalPatterns: ['arn:aws:iam::*:role/blocked-*'] }
    ],
    principal: 'arn:aws:iam::123456789012:role/blocked-role',
    action: 's3:PutObject',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  {
    name: 'principal not matching deny entry passes',
    allowPatterns: [],
    denyEntries: [
      { actionPatterns: ['s3:GetObject'], principalPatterns: ['arn:aws:iam::*:role/blocked-*'] }
    ],
    principal: 'arn:aws:iam::123456789012:role/allowed-role',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  // --- Combined allow + deny ---
  {
    name: 'principal must pass both allow patterns and deny-derived allow',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*'],
    denyDerivedAllowEntries: [
      {
        actionPatterns: ['s3:GetObject'],
        principalPatterns: ['arn:aws:iam::*:role/deploy/prod-*']
      }
    ],
    principal: 'arn:aws:iam::123456789012:role/deploy/staging-app',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: false
  },
  {
    name: 'principal passes both allow and deny-derived allow',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*'],
    denyDerivedAllowEntries: [
      {
        actionPatterns: ['s3:GetObject'],
        principalPatterns: ['arn:aws:iam::*:role/deploy/prod-*']
      }
    ],
    principal: 'arn:aws:iam::123456789012:role/deploy/prod-app',
    action: 's3:GetObject',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  // --- Multiple deny entries, only one action matches ---
  {
    name: 'multiple deny entries, only matching action entry applies',
    allowPatterns: [],
    denyEntries: [
      {
        actionPatterns: ['s3:GetObject'],
        principalPatterns: ['arn:aws:iam::*:role/blocked-for-get']
      },
      {
        actionPatterns: ['s3:PutObject'],
        principalPatterns: ['arn:aws:iam::*:role/blocked-for-put']
      }
    ],
    principal: 'arn:aws:iam::123456789012:role/blocked-for-get',
    action: 's3:PutObject',
    resourceAccount: '000000000000',
    expectedResult: true
  },
  // --- Exempt account behavior ---
  {
    name: 'same-account principal bypasses allow pattern filtering',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*'],
    principal: 'arn:aws:iam::111111111111:role/other-role',
    action: 's3:GetObject',
    resourceAccount: '111111111111',
    expectedResult: true
  },
  {
    name: 'exempt-account principal bypasses allow pattern filtering',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*'],
    exemptAccounts: ['222222222222'],
    principal: 'arn:aws:iam::222222222222:role/other-role',
    action: 's3:GetObject',
    resourceAccount: '111111111111',
    expectedResult: true
  },
  {
    name: 'same-account principal NOT matching deny-derived allow is still rejected',
    allowPatterns: [],
    denyDerivedAllowEntries: [
      {
        actionPatterns: ['secretsmanager:GetSecretValue'],
        principalPatterns: ['arn:aws:iam::*:role/allowed-*']
      }
    ],
    principal: 'arn:aws:iam::111111111111:role/not-in-allow-list',
    action: 'secretsmanager:GetSecretValue',
    resourceAccount: '111111111111',
    expectedResult: false
  },
  {
    name: 'same-account principal matching deny-derived allow passes',
    allowPatterns: [],
    denyDerivedAllowEntries: [
      {
        actionPatterns: ['secretsmanager:GetSecretValue'],
        principalPatterns: ['arn:aws:iam::*:role/allowed-*']
      }
    ],
    principal: 'arn:aws:iam::111111111111:role/allowed-role',
    action: 'secretsmanager:GetSecretValue',
    resourceAccount: '111111111111',
    expectedResult: true
  },
  {
    name: 'same-account principal is still subject to deny entry filtering',
    allowPatterns: [],
    denyEntries: [
      {
        actionPatterns: ['s3:GetObject'],
        principalPatterns: ['arn:aws:iam::*:role/blocked-*']
      }
    ],
    principal: 'arn:aws:iam::111111111111:role/blocked-role',
    action: 's3:GetObject',
    resourceAccount: '111111111111',
    expectedResult: false
  },
  {
    name: 'exempt-account principal is still subject to deny entry filtering',
    allowPatterns: [],
    exemptAccounts: ['222222222222'],
    denyEntries: [
      {
        actionPatterns: ['s3:GetObject'],
        principalPatterns: ['arn:aws:iam::*:role/blocked-*']
      }
    ],
    principal: 'arn:aws:iam::222222222222:role/blocked-role',
    action: 's3:GetObject',
    resourceAccount: '111111111111',
    expectedResult: false
  },
  {
    name: 'cross-account non-exempt principal does not bypass allow filtering',
    allowPatterns: ['arn:aws:iam::*:role/deploy/*'],
    principal: 'arn:aws:iam::333333333333:role/other-role',
    action: 's3:GetObject',
    resourceAccount: '111111111111',
    expectedResult: false
  }
]

describe('principalMatchesFilter', () => {
  for (const test of principalMatchesFilterTests) {
    const func = test.only ? it.only : it
    func(test.name, () => {
      //Given a filter
      const filter: PrincipalArnFilter = {
        allowPatterns: test.allowPatterns.map(iamPatternToRegex),
        denyDerivedAllowEntries: (test.denyDerivedAllowEntries ?? []).map((e) => ({
          actionPatterns: e.actionPatterns,
          principalPatterns: e.principalPatterns.map(iamPatternToRegex)
        })),
        denyEntries: (test.denyEntries ?? []).map((e) => ({
          actionPatterns: e.actionPatterns,
          principalPatterns: e.principalPatterns.map(iamPatternToRegex)
        })),
        exemptAccounts: new Set(test.exemptAccounts ?? [])
      }

      //When we check if the principal matches for the action
      const result = principalMatchesFilter(
        test.principal,
        test.action,
        test.resourceAccount,
        filter
      )

      //Then it should return the expected result
      expect(result).toBe(test.expectedResult)
    })
  }
})

// ---------------------------------------------------------------------------
// From a resource policy to the simulate-or-skip decision
// ---------------------------------------------------------------------------

interface PolicyDecisionTest {
  name: string
  only?: true
  statements: any[]
  /** Principals to check. The resource is in account 999999999999 */
  decisions: { principal: string; action: string; simulated: boolean }[]
}

const policyDecisionTests: PolicyDecisionTest[] = [
  {
    name: 'an allow-list repeated in a Deny keeps only the listed roles',
    statements: [
      {
        Effect: 'Allow',
        Principal: { AWS: '*' },
        Action: ['secretsmanager:DescribeSecret', 'secretsmanager:GetSecretValue'],
        Resource: '*',
        Condition: {
          StringLike: {
            'aws:PrincipalArn': [
              'arn:aws:iam::*:role/apps/*',
              'arn:aws:iam::111111111111:role/Secrets*'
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
              'arn:aws:iam::*:role/apps/*',
              'arn:aws:iam::111111111111:role/Secrets*'
            ]
          }
        }
      }
    ],
    decisions: [
      {
        principal: 'arn:aws:iam::222222222222:role/apps/orders',
        action: 'secretsmanager:GetSecretValue',
        simulated: true
      },
      {
        principal: 'arn:aws:iam::111111111111:role/SecretsReader',
        action: 'secretsmanager:GetSecretValue',
        simulated: true
      },
      {
        principal: 'arn:aws:iam::222222222222:role/SecretsReader',
        action: 'secretsmanager:GetSecretValue',
        simulated: false
      },
      // The resource account skips the Allow list, but not the Deny
      {
        principal: 'arn:aws:iam::999999999999:role/Other',
        action: 'secretsmanager:DescribeSecret',
        simulated: true
      },
      {
        principal: 'arn:aws:iam::999999999999:role/Other',
        action: 'secretsmanager:GetSecretValue',
        simulated: false
      }
    ]
  },
  {
    name: 'an account named in an Allow skips the Allow list, but not the Deny',
    statements: [
      {
        Effect: 'Allow',
        Principal: { AWS: '333333333333' },
        Action: 's3:*',
        Resource: '*'
      },
      {
        Effect: 'Allow',
        Principal: '*',
        Action: 's3:*',
        Resource: '*',
        Condition: { ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/deploy/*' } }
      },
      {
        Effect: 'Deny',
        Principal: '*',
        Action: 's3:DeleteObject',
        Resource: '*',
        Condition: { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/deploy/*' } }
      }
    ],
    decisions: [
      {
        principal: 'arn:aws:iam::333333333333:role/Reader',
        action: 's3:GetObject',
        simulated: true
      },
      {
        principal: 'arn:aws:iam::444444444444:role/Reader',
        action: 's3:GetObject',
        simulated: false
      },
      {
        principal: 'arn:aws:iam::333333333333:role/Reader',
        action: 's3:DeleteObject',
        simulated: false
      },
      {
        principal: 'arn:aws:iam::444444444444:role/deploy/release',
        action: 's3:DeleteObject',
        simulated: true
      }
    ]
  },
  {
    name: 'a Deny on listed roles applies to each of its actions and roles',
    statements: [
      {
        Effect: 'Deny',
        Principal: '*',
        Action: ['s3:PutObject', 's3:Delete*'],
        Resource: '*',
        Condition: {
          StringLike: {
            'aws:PrincipalArn': ['arn:aws:iam::*:role/readonly/*', 'arn:aws:iam::*:role/audit/*']
          }
        }
      }
    ],
    decisions: [
      {
        principal: 'arn:aws:iam::111111111111:role/readonly/viewer',
        action: 's3:PutObject',
        simulated: false
      },
      {
        principal: 'arn:aws:iam::111111111111:role/audit/viewer',
        action: 's3:DeleteObject',
        simulated: false
      },
      {
        principal: 'arn:aws:iam::111111111111:role/audit/viewer',
        action: 's3:GetObject',
        simulated: true
      },
      {
        principal: 'arn:aws:iam::111111111111:role/writer',
        action: 's3:DeleteObject',
        simulated: true
      }
    ]
  },
  {
    name: 'every Deny statement is applied, not only the first',
    statements: [
      {
        Effect: 'Deny',
        Principal: '*',
        Action: 's3:*',
        Resource: '*',
        Condition: { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/team/*' } }
      },
      {
        Effect: 'Deny',
        Principal: '*',
        Action: 's3:DeleteObject',
        Resource: '*',
        Condition: { ArnNotLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/team/admin-*' } }
      },
      {
        Effect: 'Deny',
        Principal: '*',
        Action: 's3:*',
        Resource: '*',
        Condition: { ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/team/former-*' } }
      },
      {
        Effect: 'Deny',
        Principal: '*',
        Action: 's3:PutObject',
        Resource: '*',
        Condition: { ArnLike: { 'aws:PrincipalArn': 'arn:aws:iam::*:role/team/reader-*' } }
      }
    ],
    decisions: [
      {
        principal: 'arn:aws:iam::111111111111:role/outsider',
        action: 's3:GetObject',
        simulated: false
      },
      {
        principal: 'arn:aws:iam::111111111111:role/team/writer-1',
        action: 's3:PutObject',
        simulated: true
      },
      {
        principal: 'arn:aws:iam::111111111111:role/team/writer-1',
        action: 's3:DeleteObject',
        simulated: false
      },
      {
        principal: 'arn:aws:iam::111111111111:role/team/admin-1',
        action: 's3:DeleteObject',
        simulated: true
      },
      {
        principal: 'arn:aws:iam::111111111111:role/team/former-1',
        action: 's3:GetObject',
        simulated: false
      },
      {
        principal: 'arn:aws:iam::111111111111:role/team/reader-1',
        action: 's3:PutObject',
        simulated: false
      }
    ]
  }
]

describe('principal ARN filter: from policy to decision', () => {
  for (const test of policyDecisionTests) {
    const func = test.only ? it.only : it
    func(test.name, () => {
      //Given a filter built from a resource policy
      const filter = buildPrincipalArnFilter({
        Version: '2012-10-17',
        Statement: test.statements
      })

      //When we check each principal
      const decisions = test.decisions.map(({ principal, action }) => ({
        principal,
        action,
        simulated: principalMatchesFilter(principal, action, '999999999999', filter!)
      }))

      //Then only the principals the policy cannot allow should be skipped
      expect(decisions).toEqual(test.decisions)
    })
  }
})
