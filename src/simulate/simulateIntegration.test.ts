import {
  EvaluationResult,
  type RequestAnalysis,
  RunSimulationResults
} from '@actsecurity/iam-simulate'
import { describe, expect, it } from 'vitest'
import { type IamCollectClient } from '../collect/client.js'
import { getTestDatasetClient } from '../test-datasets/testClient.js'
import {
  simulateExternalPrincipalRequest,
  simulateRequest,
  simulateVirtualPrincipal,
  SimulationRequest,
  type VirtualPrincipalSimulationRequest
} from './simulate.js'

type IntegrationSimulationVariant = 'normal' | 'externalPrincipal' | 'virtualPrincipal'

const simulateIntegrationTest: {
  only?: true
  name: string
  comment?: string

  data: string
  variant?: IntegrationSimulationVariant
  request: VirtualPrincipalSimulationRequest

  expected: EvaluationResult
  expectedError?: string
  expectedConditions?: RequestAnalysis['conditions']
  expectedPatterns?: { pattern: string; result: EvaluationResult }[]
}[] = [
  {
    name: 'collected OAI resource ARN returns a denial for a wildcard-only action',
    data: '3',
    request: {
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'collected OAI policy ARN returns a denial for a wildcard-only action',
    data: '3',
    request: {
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'virtual collected OAI returns a denial for a wildcard-only action',
    data: '3',
    variant: 'virtualPrincipal',
    request: {
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'collected OAI wildcard resource requires a resource account',
    data: '3',
    request: {
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      resourceArn: '*',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'Unable to find account ID for resource *'
  },
  {
    name: 'external OAI wildcard resource uses the external-principal restriction',
    data: '3',
    variant: 'externalPrincipal',
    request: {
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E999EXAMPLE',
      resourceArn: '*',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'External principal simulations do not support wildcard-only actions.'
  },
  {
    name: 'external OAI wildcard resource with supplied account retains the restriction',
    data: '3',
    variant: 'externalPrincipal',
    request: {
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E999EXAMPLE',
      resourceArn: '*',
      resourceAccount: '400000000003',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'External principal simulations do not support wildcard-only actions.'
  },
  {
    name: 'external OAI wildcard-only action with supplied resource account retains the restriction',
    data: '3',
    variant: 'externalPrincipal',
    request: {
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E999EXAMPLE',
      resourceAccount: '400000000003',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'External principal simulations do not support wildcard-only actions.'
  },
  {
    name: 'CloudFront OAC service principal retains its distinct bucket-policy grant',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-explicit-bucket/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'cloudfront.amazonaws.com',
      customContextKeys: { 'aws:SourceAccount': '400000000003' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'CloudFront OAC source-account mismatch does not receive the grant',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-explicit-bucket/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'cloudfront.amazonaws.com',
      customContextKeys: { 'aws:SourceAccount': '999999999999' },
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'OAI resource ARN receives the explicit S3 bucket-policy grant',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-explicit-bucket/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'OAI policy ARN receives the explicit S3 bucket-policy grant',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-explicit-bucket/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::cloudfront:user/CloudFront Origin Access Identity E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'OAI present and absent context keys satisfy Null conditions',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-context-bucket/present/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'OAI source context keys are absent in the observed request model',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-context-bucket/absent-source/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'OAI known PrincipalArn and PrincipalIsAWSService conditions match',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-context-bucket/principal/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'OAI unknown PrincipalType produces a discovery condition',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-context-bucket/conditional/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:PrincipalType',
      values: ['User'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: undefined,
          policyType: 'resource',
          statementId: 'UnknownType',
          statementIndex: 3
        }
      ]
    }
  },
  {
    name: 'OAI caller PrincipalType override can deny a conditional grant',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-context-bucket/conditional/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: { 'aws:PrincipalType': 'Service' },
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'OAI action cap denies an otherwise granted bucket policy write',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-explicit-bucket',
      resourceAccount: undefined,
      action: 's3:PutBucketPolicy',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'OAI is excluded by the CloudFront service NotPrincipal deny',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::oai-explicit-bucket/notprincipal/object',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:cloudfront::400000000002:origin-access-identity/E123EXAMPLE',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Lambda version uses matching parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-match:1',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'Lambda alias uses matching parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-match:live',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'Lambda wildcard qualifier uses matching parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-match:*',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'Lambda durable execution keeps its unknown resource tags conditional',
    data: '3',
    request: {
      resourceArn:
        'arn:aws:lambda:us-east-1:400000000002:function:tag-test-match:1/durable-execution/example/00000000-0000-4000-8000-000000000001',
      action: 'lambda:GetDurableExecution',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:ResourceTag/Owner',
      values: ['team'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: 'arn:aws:iam::400000000002:user/operator#Operator',
          policyType: 'identity',
          statementIndex: 3
        }
      ]
    }
  },
  {
    name: 'Lambda unknown parent tags leave a conditional grant',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-unknown:1',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:ResourceTag/Owner',
      values: ['team'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: 'arn:aws:iam::400000000002:user/operator#Operator',
          policyType: 'identity',
          statementIndex: 3
        }
      ]
    }
  },
  {
    name: 'Lambda version denies nonmatching parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-other:1',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Lambda alias denies nonmatching parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-other:live',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Lambda wildcard qualifier denies nonmatching parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-other:*',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Lambda version denies absent parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-empty:1',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Lambda alias denies absent parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-empty:live',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Lambda wildcard qualifier denies absent parent function tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-empty:*',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Lambda explicit empty tags override matching parent tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-match:1',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Lambda explicit matching tags override nonmatching parent tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:lambda:us-east-1:400000000002:function:tag-test-other:1',
      action: 'lambda:GetProvisionedConcurrencyConfig',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: { Owner: 'team' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'explicit matching resource tags allow an uncollected secret',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:new-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: { env: 'dev' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'strict simulation uses supplied matching resource tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:new-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: { env: 'dev' },
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'explicit S3 bucket tags allow the matching ABAC role',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::finance-bucket-w-abac',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/S3AbacRole',
      customContextKeys: {},
      resourceTags: { Dept: 'Finance' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'explicit bucket tags apply to an S3 object request',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::finance-bucket-w-abac/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::200000000002:role/S3AbacRole',
      customContextKeys: {},
      resourceTags: { Dept: 'Finance' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'explicit empty S3 bucket tags deny the ABAC role',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::finance-bucket-w-abac',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/S3AbacRole',
      customContextKeys: {},
      resourceTags: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'explicit empty resource tags override collected secret tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:dev-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'explicit nonmatching resource tags override collected secret tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:dev-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: { env: 'prod' },
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'undefined resource tags use collected secret tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:dev-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: undefined,
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'null resource tags use collected secret tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:dev-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: null,
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'null resource tags leave an uncollected secret conditional',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:new-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      resourceTags: null,
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'secretsmanager:ResourceTag/env',
      values: ['dev'],
      inverted: true,
      sources: [
        {
          effect: 'Deny',
          policyIdentifier:
            'arn:aws:organizations::400000000001:policy/o-44444444/service_control_policy/p-servicetagkeys',
          policyType: 'scp',
          orgIdentifier: '400000000002',
          statementId: 'DescribeOnlyDevSecrets',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'custom tag context overrides explicit resource tags',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:new-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: { 'secretsmanager:ResourceTag/env': 'dev' },
      resourceTags: { env: 'prod' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'valid role works with an unrelated invalid policy in the data',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:900000000001:instance/i-1234567890abcdef0',
      resourceAccount: '900000000001',
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::900000000001:role/valid',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'S3 owner condition rejects same-owner bucket access in discovery',
    data: '4',
    request: {
      resourceArn: 'arn:aws:s3:::owner-condition-bucket',
      resourceAccount: '400000000001',
      action: 's3:GetBucketLocation',
      principal: 'arn:aws:iam::400000000001:role/s3-owner-conditioned',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'S3 owner condition rejects same-owner object access in discovery',
    data: '4',
    request: {
      resourceArn: 'arn:aws:s3:::owner-condition-bucket/key',
      resourceAccount: '400000000001',
      action: 's3:GetObject',
      principal: 'arn:aws:iam::400000000001:role/s3-owner-conditioned',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'S3 owner condition allows same-owner bucket access in discovery',
    data: '4',
    request: {
      resourceArn: 'arn:aws:s3:::owner-condition-bucket',
      resourceAccount: '400000000001',
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::400000000001:role/s3-owner-conditioned',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'invalid managed identity policy returns a validation error',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:900000000001:instance/i-1234567890abcdef0',
      resourceAccount: '900000000001',
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::900000000001:role/invalididentity',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'identityPolicyErrors'
  },
  {
    name: 'invalid permissions boundary returns a validation error',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:900000000001:instance/i-1234567890abcdef0',
      resourceAccount: '900000000001',
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::900000000001:role/invalidboundary',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'permissionBoundaryErrors'
  },
  {
    name: 'invalid SCP returns a validation error',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:900000000002:instance/i-1234567890abcdef0',
      resourceAccount: '900000000002',
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::900000000002:role/invalidscp',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'serviceControlPolicyErrors'
  },
  {
    name: 'invalid RCP returns a validation error',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:900000000003:instance/i-1234567890abcdef0',
      resourceAccount: '900000000003',
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::900000000003:role/invalidrcp',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'resourceControlPolicyErrors'
  },
  {
    name: 'S3 owner condition allows same-owner object access in discovery',
    data: '4',
    request: {
      resourceArn: 'arn:aws:s3:::owner-condition-bucket/key',
      resourceAccount: '400000000001',
      action: 's3:GetObjectVersion',
      principal: 'arn:aws:iam::400000000001:role/s3-owner-conditioned',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'S3 owner condition allows bucket access with a different owner context',
    data: '4',
    request: {
      resourceArn: 'arn:aws:s3:::owner-condition-bucket',
      resourceAccount: '400000000001',
      action: 's3:GetBucketLocation',
      principal: 'arn:aws:iam::400000000001:role/s3-owner-conditioned',
      customContextKeys: { 's3:ResourceAccount': '999999999999' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'S3 owner condition allows object access with a different owner context',
    data: '4',
    request: {
      resourceArn: 'arn:aws:s3:::owner-condition-bucket/key',
      resourceAccount: '400000000001',
      action: 's3:GetObject',
      principal: 'arn:aws:iam::400000000001:role/s3-owner-conditioned',
      customContextKeys: { 's3:ResourceAccount': '999999999999' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'requested region: regional model in denied region',
    data: '3',
    request: {
      resourceArn: 'arn:aws:bedrock:eu-west-2::foundation-model/example.model-v1:0',
      resourceAccount: '400000000003',
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'requested region: regional model outside denied region',
    data: '3',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: '400000000003',
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'requested region: caller override takes precedence',
    data: '3',
    request: {
      resourceArn: 'arn:aws:bedrock:eu-west-2::foundation-model/example.model-v1:0',
      resourceAccount: '400000000003',
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: { 'aws:RequestedRegion': 'us-east-1' },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'requested region: regionless model remains discoverable',
    data: '3',
    request: {
      resourceArn: 'arn:aws:bedrock:::foundation-model/example.model-v1:0',
      resourceAccount: '400000000003',
      action: 'bedrock:InvokeModel',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'requested region: regionless model with StringEquals SCP remains discoverable',
    data: '3',
    request: {
      resourceArn: 'arn:aws:bedrock:::foundation-model/example.model-v1:0',
      resourceAccount: '400000000003',
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'requested region: IfExists SCP denies model outside permitted region',
    data: '3',
    request: {
      resourceArn: 'arn:aws:bedrock:eu-west-2::foundation-model/example.model-v1:0',
      resourceAccount: '400000000003',
      action: 'bedrock:InvokeModel',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'requested region: IfExists SCP allows model in permitted region',
    data: '3',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: '400000000003',
      action: 'bedrock:InvokeModel',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'requested region: S3 bucket uses collected region',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::region-test-bucket',
      resourceAccount: '400000000003',
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'requested region: S3 object uses collected bucket region',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::region-test-bucket/key',
      resourceAccount: '400000000003',
      action: 's3:GetObject',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'requested region: S3 object with unknown region remains discoverable',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::unknown-region-test-bucket/key',
      resourceAccount: '400000000003',
      action: 's3:GetObject',
      principal: 'arn:aws:iam::400000000003:role/region-reader',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'regionless foundation model wildcard supports identity authorization',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:::foundation-model/*',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'regional foundation model wildcard supports identity authorization',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/*',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'foundation model wildcard uses caller account and organization context',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/context.model-v1:*',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'other accountless Bedrock resource wildcard still requires account resolution',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::inference-profile/*',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'Unable to find account ID'
  },
  {
    name: 'foundation model wildcard cannot infer an account from a service principal',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:::foundation-model/*',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'bedrock.amazonaws.com',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'Unable to find account ID'
  },
  {
    name: 'regionless foundation model supports identity authorization',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'wildcard simulation returns allowed and denied resource patterns',
    data: '1',
    request: {
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      action: 's3:GetObject',
      resourceArn: 'arn:aws:s3:::wildcard-bucket/reports/*',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed',
    expectedPatterns: [
      { pattern: 'arn:aws:s3:::wildcard-bucket/reports/*', result: 'Allowed' },
      { pattern: 'arn:aws:s3:::wildcard-bucket/reports/2024/*', result: 'Allowed' },
      { pattern: 'arn:aws:s3:::wildcard-bucket/reports/private/*', result: 'ExplicitlyDenied' },
      { pattern: 'arn:aws:s3:::wildcard-bucket/reports/restricted/*', result: 'ExplicitlyDenied' }
    ]
  },
  {
    name: 'foundation model derives caller account and resource organization context',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'foundation model caller account and organization context satisfy a collected policy',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/context.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'foundation model custom resource account context overrides the generated value',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/context.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: { 'aws:ResourceAccount': '999999999999' },
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'foundation model preserves an explicit account and context',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: '100000000002',
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: { 'aws:ResourceAccount': '999999999999' },
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'foundation model derives account for a virtual user',
    data: '1',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000001:user/VirtualUser',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'foundation model derives account for a virtual role session',
    data: '1',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:sts::100000000001:assumed-role/VirtualRole/session',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'other accountless Bedrock resources still require account resolution',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::inference-profile/example',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'Unable to find account ID'
  },
  {
    name: 'foundation model identity policy allows the matching action and model',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/identity.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'foundation model identity policy does not allow a different action',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/identity.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:InvokeModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'foundation model identity policy does not allow a different model',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/other',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'foundation model allows invocation with a matching inference profile',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/identity.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:InvokeModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {
        'bedrock:InferenceProfileArn':
          'arn:aws:bedrock:us-east-1:100000000001:inference-profile/example'
      },
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'foundation model denies invocation with a different inference profile',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/identity.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:InvokeModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {
        'bedrock:InferenceProfileArn':
          'arn:aws:bedrock:us-east-1:100000000001:inference-profile/other'
      },
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'foundation model discovery preserves unknown profile condition',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/identity.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:InvokeModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'bedrock:InferenceProfileArn',
      values: ['arn:aws:bedrock:us-east-1:100000000001:inference-profile/example'],
      sources: [
        {
          policyType: 'identity',
          effect: 'Allow',
          policyIdentifier: 'arn:aws:iam::100000000001:role/S3ObjectWildcardRole#S3ObjectWildcards',
          statementId: 'ProfileInvocation',
          statementIndex: 5
        }
      ]
    }
  },
  {
    name: 'foundation model explicit identity deny',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/denied.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000001:role/S3ObjectWildcardDenyRole',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'foundation model permission boundary restriction',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'arn:aws:iam::100000000002:role/EC2Admin',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'foundation model SCP applies',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/scp-denied.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'foundation model ignores caller RCP',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'foundation model endpoint policy restriction',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: { 'aws:SourceVpce': 'vpce-00000000002' },
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'foundation model service principal cannot infer an account',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal: 'bedrock.amazonaws.com',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedError: 'Unable to find account ID'
  },
  {
    name: 'foundation model session restriction',
    data: '1',
    request: {
      resourceArn: 'arn:aws:bedrock:us-east-1::foundation-model/example.model-v1:0',
      resourceAccount: undefined,
      action: 'bedrock:GetFoundationModel',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict',
      sessionPolicy: {
        Version: '2012-10-17',
        Statement: [{ Effect: 'Allow', Action: 's3:*', Resource: '*' }]
      }
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'same account resource request with resource policy',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'same account resource request implicitly denied by session policy',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict',
      sessionPolicy: {
        Version: '2012-10-17',
        Statement: {
          Effect: 'Allow',
          Action: 'ec2:*',
          Resource: '*'
        }
      }
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'same account resource request explicitly denied by session policy',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict',
      sessionPolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: '*',
            Resource: '*'
          },
          {
            Effect: 'Deny',
            Action: 's3:*',
            Resource: '*'
          }
        ]
      }
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'cross account allowed only by resource policy',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'request blocked by SCP',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:PutBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'request blocked by RCP',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::restricted-bucket',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'AWS-managed KMS key ignores an otherwise applicable RCP deny',
    data: '2',
    request: {
      resourceArn: 'arn:aws:kms:us-east-1:400000000002:key/test-key-aws-managed',
      resourceAccount: undefined,
      action: 'kms:Decrypt',
      principal: 'arn:aws:iam::400000000002:role/kms-user',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'kms:RetireGrant ignores an otherwise applicable RCP deny',
    data: '2',
    request: {
      resourceArn: 'arn:aws:kms:us-east-1:400000000002:key/test-key-retire-grant',
      resourceAccount: undefined,
      action: 'kms:RetireGrant',
      principal: 'arn:aws:iam::400000000002:role/kms-user',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'service principal assuming a service-linked role ignores an otherwise applicable RCP deny',
    data: '3',
    request: {
      resourceArn:
        'arn:aws:iam::400000000002:role/aws-service-role/example.amazonaws.com/AWSServiceRoleForExample',
      resourceAccount: undefined,
      action: 'sts:AssumeRole',
      principal: 'example.amazonaws.com',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'Wildcard blocked by SCP',
    data: '1',
    request: {
      resourceArn: undefined,
      resourceAccount: undefined,
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:iam::100000000002:user/user1',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'Wildcard blocked by RCP',
    data: '1',
    request: {
      resourceArn: undefined,
      resourceAccount: undefined,
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:iam::100000000002:user/user2',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'wildcard-only S3 action has no resource tags to escape an RCP deny in discovery mode',
    data: '1',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: undefined,
      resourceAccount: undefined,
      action: 's3:ListAllMyBuckets',
      principal: 'arn:aws:iam::100000000002:role/TagExemptCaller',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'wildcard-only KMS action has no resource tags to escape an RCP deny in discovery mode',
    data: '1',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: undefined,
      resourceAccount: undefined,
      action: 'kms:ListKeys',
      principal: 'arn:aws:iam::100000000002:role/TagExemptCaller',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'wildcard-only action that lists resource tag keys keeps its resource tags unknown in discovery mode',
    data: '1',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: undefined,
      resourceAccount: undefined,
      action: 'kms:CreateKey',
      principal: 'arn:aws:iam::100000000002:role/TagExemptCaller',
      inlinePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: 'kms:CreateKey',
            Resource: '*',
            Condition: { StringEquals: { 'aws:ResourceTag/exempt': 'true' } }
          }
        ]
      },
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'resource action with an unknown ARN keeps its resource tags unknown in discovery mode',
    data: '1',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: undefined,
      resourceAccount: '100000000002',
      action: 's3:GetObject',
      principal: 'arn:aws:iam::100000000002:role/TagExemptCaller',
      inlinePolicy: {
        Version: '2012-10-17',
        Statement: [
          {
            Effect: 'Allow',
            Action: 's3:GetObject',
            Resource: '*',
            Condition: { StringEquals: { 'aws:ResourceTag/exempt': 'true' } }
          }
        ]
      },
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'Implicit deny by Permission Boundary',
    data: '1',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:100000000002:instance/i-1234567890abcdef0',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::100000000002:role/EC2Admin',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Cross org request allowed',
    comment: "This uses a user in the root account, so SCPs don't apply",
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal:
        'arn:aws:iam::200000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'Cross org blocked by SCP',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:user/user1',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'Cross org blocked by RCP',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734/data.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal:
        'arn:aws:iam::200000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'Delete AWS Managed Policy',
    data: '1',
    request: {
      resourceArn: 'arn:aws:iam::aws:policy/AdministratorAccess',
      resourceAccount: '200000000001',
      action: 'iam:DeletePolicy',
      principal:
        'arn:aws:iam::200000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Get VPCE from aws:SourceVpc allowed',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {
        'aws:SourceVpc': 'vpc-00000000001'
      },
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'Get VPCE from aws:SourceVpc ExplicitlyDenied',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {
        'aws:SourceVpc': 'vpc-00000000002'
      },
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'Get VPCE from aws:SourceVpc ImplicitlyDenied',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {
        'aws:SourceVpc': 'vpc-00000000003'
      },
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Get VPCE from aws:SourceVpce Allowed',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {
        'aws:SourceVpce': 'vpce-00000000001'
      },
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'Get VPCE from aws:SourceVpce ExplicitlyDenied',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {
        'aws:SourceVpce': 'vpce-00000000002'
      },
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'Get VPCE from aws:SourceVpce ImplicitlyDenied',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {
        'aws:SourceVpce': 'vpce-00000000003'
      },
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Get S3 Object with bucket policy allowing access',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::who-can-principal/an-object.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'vpc condition ignored in Discovery mode without a context-key constraint',
    comment:
      'VpcBucketRole has an Allow for s3:ListBucket conditioned on aws:SourceVpc. In Discovery mode the condition key is not in knownContextKeys, so it is ignored and the Allow applies.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::vpc-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'fully-known Discovery constraint causes vpc condition to be evaluated and deny access',
    comment:
      'Same request as above, but with aws:SourceVpc marked fully known. The condition is enforced: no value is present, so it fails and the Allow does not apply.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::vpc-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: {},
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 'aws:SourceVpc', presenceIsKnown: true, valueIsKnown: true }
      ]
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'caller known-value constraint preserves a mismatching custom context value',
    comment:
      'The caller marks an alternate-case SourceVpc key as fully known, so the mismatching custom value remains authoritative and the conditional Allow does not apply.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::vpc-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: { 'aws:SourceVpc': 'vpc-not-allowed' },
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 'AWS:sourcevpc', presenceIsKnown: true, valueIsKnown: true }
      ]
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'caller unknown-value constraint overrides a known custom context value',
    comment:
      'The caller keeps SourceVpc presence known but declares its mismatching custom value non-authoritative, so Discovery returns the conditional Allow.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::vpc-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: { 'aws:SourceVpc': 'vpc-not-allowed' },
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 'AWS:sourcevpc', presenceIsKnown: true, valueIsKnown: false }
      ]
    },
    expected: 'Allowed'
  },
  {
    name: 'caller unknown-presence constraint overrides a known custom context value',
    comment:
      'The caller declares both SourceVpc presence and value non-authoritative, so Discovery returns the conditional Allow despite the mismatching custom value.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::vpc-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: { 'aws:SourceVpc': 'vpc-not-allowed' },
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 'AWS:sourcevpc', presenceIsKnown: false, valueIsKnown: false }
      ]
    },
    expected: 'Allowed'
  },
  {
    name: 'caller can model a present s3:authType with an unknown value',
    comment:
      'The placeholder custom values establish both keys as present. The caller marks only authType non-authoritative, so its nonmatching condition remains a conditional Allow while the TLS condition is denied.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::context-key-bucket',
      resourceAccount: '200000000002',
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: {
        's3:authType': 'placeholder-auth-type',
        's3:TlsVersion': '1.1'
      },
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 's3:authType', presenceIsKnown: true, valueIsKnown: false }
      ]
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 's3:authType',
      values: ['REST-HEADER'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: 'arn:aws:iam::200000000002:role/VpcBucketRole#ListBucket',
          policyType: 'identity',
          statementIndex: 2
        }
      ]
    }
  },
  {
    name: 'caller can model a present s3:TlsVersion with an unknown value',
    comment:
      'The placeholder custom values establish both keys as present. The caller marks only TlsVersion non-authoritative, so its nonmatching condition remains a conditional Allow while the authType condition is denied.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::context-key-bucket',
      resourceAccount: '200000000002',
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: {
        's3:authType': 'placeholder-auth-type',
        's3:TlsVersion': '1.1'
      },
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 's3:TlsVersion', presenceIsKnown: true, valueIsKnown: false }
      ]
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'NumericGreaterThanEquals',
      key: 's3:TlsVersion',
      values: ['1.2'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: 'arn:aws:iam::200000000002:role/VpcBucketRole#ListBucket',
          policyType: 'identity',
          statementIndex: 3
        }
      ]
    }
  },
  {
    name: 'known presence allows a Null false condition when authType value is unknown',
    comment:
      'The custom placeholder establishes authType presence while the caller marks its value unknown. Null false only depends on presence, so the Allow applies without a conditional result.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::context-key-present-bucket',
      resourceAccount: '200000000002',
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: { 's3:authType': 'placeholder-auth-type' },
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 's3:authType', presenceIsKnown: true, valueIsKnown: false }
      ]
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'known presence rejects a Null true condition when TlsVersion value is unknown',
    comment:
      'The custom placeholder establishes TlsVersion presence while the caller marks its value unknown. Null true only depends on absence, so the Allow does not apply.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::context-key-absent-bucket',
      resourceAccount: '200000000002',
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: { 's3:TlsVersion': '1.1' },
      simulationMode: 'Discovery',
      discoveryContextKeyConstraints: [
        { keyName: 's3:TlsVersion', presenceIsKnown: true, valueIsKnown: false }
      ]
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'resource policy Deny with aws:SourceArn treats presence as known and value as unknown',
    comment:
      'The role has an identity Allow for s3:PutObject, but the bucket policy has a Deny gated by ArnNotEquals aws:SourceArn. SourceArn is absent for an IAM principal request, so the negated condition matches and the explicit Deny applies.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::source-arn-deny-bucket/object.txt',
      resourceAccount: undefined,
      action: 's3:PutObject',
      principal: 'arn:aws:iam::200000000002:role/S3CrossAccountRole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'service principal can write when aws:SourceArn is present with an unknown value',
    comment:
      'The bucket policy allows CloudTrail to write for a matching SourceArn and denies writes for a nonmatching SourceArn. In Discovery mode a service request has a present SourceArn whose exact value is unknown, so the possible Allow matches while the negated Deny cannot definitively apply. No custom context is required.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::source-arn-deny-bucket/object.txt',
      resourceAccount: undefined,
      action: 's3:PutObject',
      principal: 'cloudtrail.amazonaws.com',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'caller-provided matching SourceArn is authoritative in Discovery mode',
    comment:
      'An explicit matching SourceArn must be evaluated exactly rather than as the service-principal placeholder value.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::source-arn-deny-bucket/object.txt',
      resourceAccount: undefined,
      action: 's3:PutObject',
      principal: 'cloudtrail.amazonaws.com',
      customContextKeys: {
        'aws:SourceArn': 'arn:aws:cloudtrail:us-east-1:200000000002:trail/example'
      },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'caller-provided nonmatching SourceArn is authoritative in Discovery mode',
    comment:
      'An explicit nonmatching SourceArn must trigger the bucket policy Deny rather than remain conditionally allowed.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::source-arn-deny-bucket/object.txt',
      resourceAccount: undefined,
      action: 's3:PutObject',
      principal: 'cloudtrail.amazonaws.com',
      customContextKeys: {
        'aws:SourceArn': 'arn:aws:cloudtrail:us-east-1:200000000002:channel/example'
      },
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied'
  },
  {
    name: 'caller-provided matching SourceVpc is authoritative in Discovery mode',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::vpc-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: {
        'aws:SourceVpc': 'vpc-123456789'
      },
      simulationMode: 'Discovery'
    },
    expected: 'Allowed'
  },
  {
    name: 'alternate-case caller-provided nonmatching SourceVpc is authoritative in Discovery mode',
    comment:
      'IAM context key matching is case-insensitive, so this custom value must replace derived context and make the Allow fail.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::vpc-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::200000000002:role/VpcBucketRole',
      customContextKeys: {
        'AWS:sourceVpc': 'vpc-other'
      },
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'resource policy Allow without Principal does not allow cross-account access',
    comment:
      'The Allow statement on no-principal-bucket has no Principal element. Cross-account access requires both identity and resource policy allows; with the Allow silent, the request is ImplicitlyDenied.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::no-principal-bucket',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000001:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'resource policy Deny without Principal does not deny same-account access',
    comment:
      'The Deny statement on no-principal-bucket has no Principal element. The SSO admin on account 100000000002 has *:* via AdministratorAccess; the Deny must not fire because its principal element is absent.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::no-principal-bucket',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal:
        'arn:aws:iam::100000000002:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_AdministratorAccess_0fed56ec5d997fc5',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'sibling statement in no-Principal resource policy still matches',
    comment:
      'IAMCollect has no s3:ListBucket in identity and no permission boundary; the sole grant for s3:ListBucket on no-principal-bucket is the third (sibling) statement in the bucket policy that names IAMCollect explicitly.',
    data: '1',
    request: {
      resourceArn: 'arn:aws:s3:::no-principal-bucket',
      resourceAccount: undefined,
      action: 's3:ListBucket',
      principal: 'arn:aws:iam::100000000002:role/IAMCollect',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'Discovery treats a matching stored tag as strict without TagSession',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/static-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Discovery treats a matching stored tag as conditional with unrestricted TagSession',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/dynamic-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:PrincipalTag/Department',
      values: ['Engineering'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: undefined,
          policyType: 'resource',
          statementId: 'AllowEngineeringDepartment',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Discovery keeps a stored tag strict when a finite allowlist excludes it',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/limited-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Discovery makes a stored tag conditional when unioned finite allowlists include it',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/union-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:PrincipalTag/Department',
      values: ['Engineering'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: undefined,
          policyType: 'resource',
          statementId: 'AllowEngineeringDepartment',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Discovery treats an absent tag as authoritatively absent without TagSession',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/absent-static-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery treats an absent tag as conditional with unrestricted TagSession',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/absent-dynamic-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:PrincipalTag/Department',
      values: ['Engineering'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: undefined,
          policyType: 'resource',
          statementId: 'AllowEngineeringDepartment',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Discovery treats an absent tag as conditional when a finite allowlist includes it',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/absent-allowlisted-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:PrincipalTag/Department',
      values: ['Engineering'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: undefined,
          policyType: 'resource',
          statementId: 'AllowEngineeringDepartment',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Discovery treats an absent tag as strict when a finite allowlist excludes it',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/absent-excluded-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery can satisfy a nonmatching stored tag through a mutable session tag',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/mismatched-dynamic-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:PrincipalTag/Department',
      values: ['Engineering'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: undefined,
          policyType: 'resource',
          statementId: 'AllowEngineeringDepartment',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Discovery denies a nonmatching stored tag when it is immutable',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/mismatched-static-tag-role',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery keeps collected IAM user tags strict',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:user/tagged-user',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies an IAM user with a nonmatching stored tag',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:user/mismatched-tag-user',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies an IAM user with a missing tag',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:user/untagged-user',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery uses the canonical role trust policy for an assumed-role session',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:sts::600000000001:assumed-role/dynamic-tag-role/integration-test',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'aws:PrincipalTag/Department',
      values: ['Engineering'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: undefined,
          policyType: 'resource',
          statementId: 'AllowEngineeringDepartment',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Strict mode uses a matching stored tag even when sessions may override it',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/dynamic-tag-role',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'root principal can use a same-account KMS key whose key policy delegates to its account',
    data: '2',
    request: {
      resourceArn: 'arn:aws:kms:us-east-1:400000000002:key/test-key-account-root',
      resourceAccount: undefined,
      action: 'kms:Decrypt',
      principal: 'arn:aws:iam::400000000002:root',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'root principal cannot assume a same-account role even when the trust policy allows its account',
    data: '2',
    request: {
      resourceArn: 'arn:aws:iam::400000000002:role/account-root-trust-target',
      resourceAccount: undefined,
      action: 'sts:AssumeRole',
      principal: 'arn:aws:iam::400000000002:root',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'root principal cannot assume a cross-account role even when the trust policy allows its account',
    data: '2',
    request: {
      resourceArn: 'arn:aws:iam::400000000002:role/mixed-service-iam-target',
      resourceAccount: undefined,
      action: 'sts:AssumeRole',
      principal: 'arn:aws:iam::400000000001:root',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'external root principal can use a KMS key that allows its account',
    data: '2',
    variant: 'externalPrincipal',
    request: {
      resourceArn: 'arn:aws:kms:us-east-1:400000000002:key/test-key-account-root',
      resourceAccount: undefined,
      action: 'kms:Decrypt',
      principal: 'arn:aws:iam::400000000002:root',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'external root principal cannot assume a role even when its trust policy allows the account',
    data: '2',
    variant: 'externalPrincipal',
    request: {
      resourceArn: 'arn:aws:iam::400000000002:role/account-root-trust-target',
      resourceAccount: undefined,
      action: 'sts:AssumeRole',
      principal: 'arn:aws:iam::400000000002:root',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'virtual root principal can use a KMS key that allows its account',
    data: '2',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: 'arn:aws:kms:us-east-1:400000000002:key/test-key-account-root',
      resourceAccount: undefined,
      action: 'kms:Decrypt',
      principal: 'arn:aws:iam::400000000002:root',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed'
  },
  {
    name: 'virtual root principal cannot assume a role even when its trust policy allows the account',
    data: '2',
    variant: 'virtualPrincipal',
    request: {
      resourceArn: 'arn:aws:iam::400000000002:role/account-root-trust-target',
      resourceAccount: undefined,
      action: 'sts:AssumeRole',
      principal: 'arn:aws:iam::400000000002:root',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied'
  },
  {
    name: 'Strict mode denies an absent tag even when a session could supply it',
    data: '3',
    request: {
      resourceArn: 'arn:aws:s3:::conditional-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::600000000001:role/absent-dynamic-tag-role',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Strict mode allows a secret whose secretsmanager:ResourceTag/env is dev',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:dev-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Discovery allows a secret whose secretsmanager:ResourceTag/env is dev',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:dev-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Strict mode denies a secret whose secretsmanager:ResourceTag/env is prod',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:prod-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies a secret whose secretsmanager:ResourceTag/env is prod',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:prod-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Strict mode denies an untagged secret on secretsmanager:ResourceTag/env',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:untagged-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies an untagged secret on secretsmanager:ResourceTag/env',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:untagged-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery makes secretsmanager:ResourceTag/env conditional for an uncollected secret',
    comment: 'The dataset does not collect this secret, so its tags are unknown.',
    data: '3',
    request: {
      resourceArn: 'arn:aws:secretsmanager:us-east-1:400000000002:secret:new-db-AbCdEf',
      resourceAccount: undefined,
      action: 'secretsmanager:DescribeSecret',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'secretsmanager:ResourceTag/env',
      values: ['dev'],
      inverted: true,
      sources: [
        {
          effect: 'Deny',
          policyIdentifier:
            'arn:aws:organizations::400000000001:policy/o-44444444/service_control_policy/p-servicetagkeys',
          policyType: 'scp',
          orgIdentifier: '400000000002',
          statementId: 'DescribeOnlyDevSecrets',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Strict mode allows an instance whose ec2:ResourceTag/env is dev',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:400000000002:instance/i-0de00000000000000',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Discovery allows an instance whose ec2:ResourceTag/env is dev',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:400000000002:instance/i-0de00000000000000',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Strict mode denies an instance whose ec2:ResourceTag/env is prod',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:400000000002:instance/i-0b0d0000000000000',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies an instance whose ec2:ResourceTag/env is prod',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:400000000002:instance/i-0b0d0000000000000',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Strict mode denies an untagged instance on ec2:ResourceTag/env',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:400000000002:instance/i-0aa00000000000000',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies an untagged instance on ec2:ResourceTag/env',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:400000000002:instance/i-0aa00000000000000',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ImplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery makes ec2:ResourceTag/env conditional for an uncollected instance',
    comment: 'The dataset does not collect this instance, so its tags are unknown.',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ec2:us-east-1:400000000002:instance/i-0ff00000000000000',
      resourceAccount: undefined,
      action: 'ec2:TerminateInstances',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'ec2:ResourceTag/env',
      values: ['dev'],
      sources: [
        {
          effect: 'Allow',
          policyIdentifier: 'arn:aws:iam::400000000002:user/operator#Operator',
          policyType: 'identity',
          statementIndex: 1
        }
      ]
    }
  },
  {
    name: 'Strict mode allows a parameter whose ssm:resourceTag/env is dev',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ssm:us-east-1:400000000002:parameter/dev/db-host',
      resourceAccount: undefined,
      action: 'ssm:GetParameter',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Discovery allows a parameter whose ssm:resourceTag/env is dev',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ssm:us-east-1:400000000002:parameter/dev/db-host',
      resourceAccount: undefined,
      action: 'ssm:GetParameter',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: undefined
  },
  {
    name: 'Strict mode denies a parameter whose ssm:resourceTag/env is prod',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ssm:us-east-1:400000000002:parameter/prod/db-host',
      resourceAccount: undefined,
      action: 'ssm:GetParameter',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies a parameter whose ssm:resourceTag/env is prod',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ssm:us-east-1:400000000002:parameter/prod/db-host',
      resourceAccount: undefined,
      action: 'ssm:GetParameter',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Strict mode denies an untagged parameter on ssm:resourceTag/env',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ssm:us-east-1:400000000002:parameter/untagged/db-host',
      resourceAccount: undefined,
      action: 'ssm:GetParameter',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Strict'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery denies an untagged parameter on ssm:resourceTag/env',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ssm:us-east-1:400000000002:parameter/untagged/db-host',
      resourceAccount: undefined,
      action: 'ssm:GetParameter',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'ExplicitlyDenied',
    expectedConditions: undefined
  },
  {
    name: 'Discovery makes ssm:resourceTag/env conditional for an uncollected parameter',
    comment: 'The dataset does not collect this parameter, so its tags are unknown.',
    data: '3',
    request: {
      resourceArn: 'arn:aws:ssm:us-east-1:400000000002:parameter/new/db-host',
      resourceAccount: undefined,
      action: 'ssm:GetParameter',
      principal: 'arn:aws:iam::400000000002:user/operator',
      customContextKeys: {},
      simulationMode: 'Discovery'
    },
    expected: 'Allowed',
    expectedConditions: {
      conditionType: 'condition',
      op: 'StringEquals',
      key: 'ssm:resourceTag/env',
      values: ['dev'],
      inverted: true,
      sources: [
        {
          effect: 'Deny',
          policyIdentifier:
            'arn:aws:organizations::400000000001:policy/o-44444444/service_control_policy/p-servicetagkeys',
          policyType: 'scp',
          orgIdentifier: '400000000002',
          statementId: 'ReadOnlyDevParameters',
          statementIndex: 2
        }
      ]
    }
  }
]

/**
 * Execute the selected public simulation entry point with a shared integration-test request.
 *
 * @param variant the public iam-lens simulation variant to run
 * @param request the request common to every tested variant
 * @param collectClient the dataset-backed IAM collection client
 * @returns the normalized simulation request and result
 */
async function runIntegrationSimulation(
  variant: IntegrationSimulationVariant,
  request: VirtualPrincipalSimulationRequest,
  collectClient: IamCollectClient
) {
  switch (variant) {
    case 'externalPrincipal': {
      return simulateExternalPrincipalRequest(request, collectClient)
    }
    case 'virtualPrincipal': {
      return simulateVirtualPrincipal(request, collectClient)
    }
    case 'normal': {
      return simulateRequest(request, collectClient)
    }
  }
}

describe('simulateIntegrationTest', () => {
  for (const test of simulateIntegrationTest) {
    const { name, only, data, request, expected } = test
    const testFn = only ? it.only : it

    testFn(name, async () => {
      // Given a client
      const collectClient = await getTestDatasetClient(test.data)

      if (
        test.expectedError?.endsWith('PolicyErrors') ||
        test.expectedError === 'permissionBoundaryErrors'
      ) {
        //When the collected policy is invalid, assert its structured diagnostics
        const { result } = await runIntegrationSimulation(
          test.variant ?? 'normal',
          request,
          collectClient
        )
        expect(result.resultType).toBe('error')
        if (result.resultType !== 'error') {
          throw new Error(`Expected an error result, received ${result.resultType}`)
        }
        expect(result.errors.message).toBe('policy.errors')
        expect(result.errors).toHaveProperty(test.expectedError)
        if (
          test.expectedError === 'identityPolicyErrors' ||
          test.expectedError === 'permissionBoundaryErrors'
        ) {
          expect(JSON.stringify(result.errors)).toContain(
            'One of Resource or NotResource is required in an identity policy statement'
          )
        } else {
          expect(JSON.stringify(result.errors)).toContain(
            'Policy must be an object, received type boolean'
          )
        }
      } else if (test.expectedError) {
        //If an error is expected
        // Then it should match the expected error
        await expect(
          runIntegrationSimulation(test.variant ?? 'normal', request, collectClient)
        ).rejects.toThrow(test.expectedError)
      } else {
        // When we run the simulation
        const response = await runIntegrationSimulation(
          test.variant ?? 'normal',
          request,
          collectClient
        )
        const { result } = response

        // Then the result should not have errors
        assertSuccessfulResult(result)

        // And the result should match the expected result
        if (result.overallResult !== expected) {
          console.log(JSON.stringify(getRcpAnalysisForLogging(result), null, 2))
        }
        expect(result.overallResult).toEqual(test.expected)

        if (test.expectedPatterns) {
          if (result.resultType !== 'wildcard') {
            throw new Error(`Expected a wildcard simulation result, received ${result.resultType}`)
          }
          expect(result.results).toHaveLength(test.expectedPatterns.length)
          expect(
            result.results.map((item) => ({
              pattern: item.resourcePattern,
              result: item.analysis.result
            }))
          ).toEqual(expect.arrayContaining(test.expectedPatterns))
        }

        if (Object.hasOwn(test, 'expectedConditions')) {
          if (result.resultType !== 'single') {
            throw new Error(`Expected a single simulation result, received ${result.resultType}`)
          }
          expect(result.result.analysis.conditions).toEqual(test.expectedConditions)
        }
      }
    })
  }
})

describe('simulatePrincipalDoesNotExist', () => {
  it('should throw an error if the principal does not exist', async () => {
    // Given a request with a non-existent principal
    const collectClient = await getTestDatasetClient('1')
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::100000000002:role/NonExistentRole',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    await expect(simulateRequest(request, collectClient)).rejects.toThrow(
      new RegExp('Principal arn:aws:iam::100000000002:role/NonExistentRole does not exist.*')
    )
  })

  it('should throw an error if the removed ignoreMissingPrincipal option is true', async () => {
    //Given a request with a non-existent principal and the removed legacy option
    const collectClient = await getTestDatasetClient('1')
    const request: SimulationRequest & { ignoreMissingPrincipal: boolean } = {
      resourceArn: 'arn:aws:s3:::iam-data-482734',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::100000000002:role/NonExistentRole',
      customContextKeys: {},
      simulationMode: 'Strict',
      ignoreMissingPrincipal: true
    }

    //When running the simulation with the legacy runtime property
    const simulation = simulateRequest(request, collectClient)

    //Then the missing principal should still be rejected
    await expect(simulation).rejects.toThrow(
      new RegExp('Principal arn:aws:iam::100000000002:role/NonExistentRole does not exist.*')
    )
  })
})

describe('s3 ABAC', () => {
  it('strict mode should not allow ABAC access when ABAC is not enabled on the bucket and tags match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with matching tags but ABAC not enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::finance-bucket',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be ImplicitlyDenied (ABAC conditions are not evaluated when ABAC is not enabled)
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  it('strict mode should allow ABAC access when ABAC is enabled on the bucket and tags match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with matching tags and ABAC enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::finance-bucket-w-abac',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be Allowed (ABAC conditions match)
    expect(result.overallResult).toEqual('Allowed')
  })

  it('strict mode should not allow ABAC access when ABAC is not enabled on the bucket and the tags do not match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with non-matching tags and ABAC not enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::sales-bucket',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be ImplicitlyDenied (no matching policy)
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  it('strict mode should not allow ABAC access when ABAC is enabled on the bucket and the tags do not match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with non-matching tags even though ABAC is enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::sales-bucket-w-abac',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be ImplicitlyDenied (tags don't match the condition)
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  ///
  it('discovery mode should not allow ABAC access when ABAC is not enabled on the bucket and tags match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with matching tags but ABAC not enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::finance-bucket',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be ImplicitlyDenied (ABAC conditions are not evaluated when ABAC is not enabled)
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  it('discovery mode should not allow ABAC access to a bucket object when ABAC is not enabled on the bucket and tags match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket object with matching tags but ABAC not enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::finance-bucket/report.pdf',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be ImplicitlyDenied (ABAC conditions are not evaluated when ABAC is not enabled)
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  it('discovery mode should allow ABAC access to a bucket object when ABAC is enabled on the bucket and tags match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with matching tags and ABAC enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::finance-bucket-w-abac/report.pdf',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be Allowed (ABAC conditions match)
    expect(result.overallResult).toEqual('Allowed')
  })

  it('discovery mode should allow ABAC access when ABAC is enabled on the bucket and tags match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with matching tags and ABAC enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::finance-bucket-w-abac',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be Allowed (ABAC conditions match)
    expect(result.overallResult).toEqual('Allowed')
  })

  it('discovery mode should not allow ABAC access when ABAC is not enabled on the bucket and the tags do not match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with non-matching tags and ABAC not enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::sales-bucket',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be ImplicitlyDenied (no matching policy)
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  it('discovery mode should not allow ABAC access when ABAC is enabled on the bucket and the tags do not match', async () => {
    // Given a client with test data
    const collectClient = await getTestDatasetClient('1')

    // And a request to access a bucket with non-matching tags even though ABAC is enabled
    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::sales-bucket-w-abac',
      resourceAccount: undefined,
      action: 's3:GetBucketPolicy',
      principal: 'arn:aws:iam::200000000002:role/s3abacrole',
      customContextKeys: {},
      simulationMode: 'Discovery'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should not have errors
    assertSuccessfulResult(result)

    // And the result should be ImplicitlyDenied (tags don't match the condition)
    expect(result.overallResult).toEqual('ImplicitlyDenied')
  })

  describe('overrides', () => {
    it('strict mode should use ABAC override when ABAC is not enabled on the bucket and tags match', async () => {
      // Given a client with test data
      const collectClient = await getTestDatasetClient('1')

      // And a request to access a bucket with matching tags but ABAC not enabled
      const request: SimulationRequest = {
        resourceArn: 'arn:aws:s3:::finance-bucket',
        resourceAccount: undefined,
        action: 's3:GetBucketPolicy',
        principal: 'arn:aws:iam::200000000002:role/s3abacrole',
        customContextKeys: {},
        simulationMode: 'Strict',
        s3AbacOverride: 'enabled'
      }

      // When we run the simulation
      const { result } = await simulateRequest(request, collectClient)

      // Then the result should not have errors
      assertSuccessfulResult(result)

      // And the result should be Allowed (ABAC override is enabled)
      expect(result.overallResult).toEqual('Allowed')
    })

    it('strict mode should use ABAC override when ABAC is enabled on the bucket and tags match', async () => {
      // Given a client with test data
      const collectClient = await getTestDatasetClient('1')

      // And a request to access a bucket with matching tags and ABAC enabled
      const request: SimulationRequest = {
        resourceArn: 'arn:aws:s3:::finance-bucket-w-abac',
        resourceAccount: undefined,
        action: 's3:GetBucketPolicy',
        principal: 'arn:aws:iam::200000000002:role/s3abacrole',
        customContextKeys: {},
        simulationMode: 'Strict',
        s3AbacOverride: 'disabled'
      }

      // When we run the simulation
      const { result } = await simulateRequest(request, collectClient)

      // Then the result should not have errors
      assertSuccessfulResult(result)

      // And the result should be ImplicitlyDenied because ABAC is disabled by the override
      expect(result.overallResult).toEqual('ImplicitlyDenied')
    })
  })
})

describe('s3 Block Public Access', () => {
  it('should deny cross-account public bucket access when only bucket-level RestrictPublicBuckets is enabled', async () => {
    // Given a client with a public bucket policy, bucket-level Block Public Access enabled,
    // and account-level Block Public Access disabled
    const collectClient = await getTestDatasetClient('2')

    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::bucket-bpa-public-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::400000000001:role/alpha-role',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should be denied by the effective S3 BPA setting
    assertSuccessfulResult(result)
    expect(result.overallResult).toEqual('ExplicitlyDenied')
  })

  it('should deny cross-account public bucket access when account-level RestrictPublicBuckets is enabled', async () => {
    // Given a client with a public bucket policy and account-level Block Public Access enabled
    const collectClient = await getTestDatasetClient('2')

    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::account-bpa-public-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::400000000001:role/alpha-role',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should be denied by the effective S3 BPA setting
    assertSuccessfulResult(result)
    expect(result.overallResult).toEqual('ExplicitlyDenied')
  })

  it('should allow cross-account public bucket access when RestrictPublicBuckets is disabled', async () => {
    // Given a client with a public bucket policy and Block Public Access disabled
    const collectClient = await getTestDatasetClient('2')

    const request: SimulationRequest = {
      resourceArn: 'arn:aws:s3:::no-bpa-public-bucket/report.txt',
      resourceAccount: undefined,
      action: 's3:GetObject',
      principal: 'arn:aws:iam::400000000001:role/alpha-role',
      customContextKeys: {},
      simulationMode: 'Strict'
    }

    // When we run the simulation
    const { result } = await simulateRequest(request, collectClient)

    // Then the result should remain allowed without an effective S3 BPA restriction
    assertSuccessfulResult(result)
    expect(result.overallResult).toEqual('Allowed')
  })
})

function assertSuccessfulResult(
  result: RunSimulationResults
): asserts result is Exclude<RunSimulationResults, { resultType: 'error' }> {
  if (result.resultType === 'error') {
    throw new Error(`Simulation error: ${result.errors.message}`)
  }
}

function getRcpAnalysisForLogging(result: RunSimulationResults) {
  if (result.resultType === 'single') {
    return result.result.analysis.rcpAnalysis
  }
  if (result.resultType === 'wildcard') {
    return result.results.map((entry) => entry.analysis.rcpAnalysis)
  }
  return result.errors
}
