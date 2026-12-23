import { describe, expect, it } from 'vitest'
import { actionsForWhoCan, findResourceTypeForArn, type ResourceAccessRequest } from './whoCan.js'

const findResourceTypeForArnTests: {
  only?: boolean
  input: string
  expected: {
    service: string
    key: string
  }
}[] = [
  {
    input: 'arn:aws:s3:::my-bucket',
    expected: {
      service: 's3',
      key: 'bucket'
    }
  },
  {
    input: 'arn:aws:S3:::my-bucket',
    expected: {
      service: 's3',
      key: 'bucket'
    }
  },
  {
    input: 'arn:aws:s3:::my-bucket/a',
    expected: {
      service: 's3',
      key: 'object'
    }
  },
  {
    input: 'arn:aws:s3:::my-bucket/a/b/c',
    expected: {
      service: 's3',
      key: 'object'
    }
  },
  {
    input: 'arn:aws:iam::123456789012:user/DavidKerber',
    expected: {
      service: 'iam',
      key: 'user'
    }
  },
  {
    input: 'arn:aws:iam::123456789012:user/Admin/DavidKerber',
    expected: {
      service: 'iam',
      key: 'user'
    }
  },
  {
    input: 'arn:aws:iam::123456789012:group/Admins',
    expected: {
      service: 'iam',
      key: 'group'
    }
  },
  {
    input: 'arn:aws:ec2:us-west-2:123456789012:instance/i-0123456789abcdef0',
    expected: {
      service: 'ec2',
      key: 'instance'
    }
  },
  {
    input: 'arn:aws:dynamodb:us-east-1:123456789012:table/Books',
    expected: {
      service: 'dynamodb',
      key: 'table'
    }
  },
  {
    input: 'arn:aws:kinesis:us-east-1:123456789012:stream/data-stream',
    expected: {
      service: 'kinesis',
      key: 'stream'
    }
  },
  {
    input: 'arn:aws:sns:us-east-1:123456789012:my-topic',
    expected: {
      service: 'sns',
      key: 'topic'
    }
  },
  {
    input: 'arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/myFunction',
    expected: {
      service: 'logs',
      key: 'log-group'
    }
  },
  {
    input:
      'arn:aws:logs:us-east-1:123456789012:log-group:/aws/lambda/myFunction:log-stream:fh389r7cj292h',
    expected: {
      service: 'logs',
      key: 'log-stream'
    }
  },
  {
    input: 'arn:aws:ecr:us-west-2:123456789012:repository/my-repo',
    expected: { service: 'ecr', key: 'repository' }
  },
  {
    input: 'arn:aws:ecr:us-west-2:123456789012:repository/my-repo:latest',
    expected: { service: 'ecr', key: 'repository' }
  },
  {
    input:
      'arn:aws:ecr:us-west-2:123456789012:repository/my-repo@sha256:abcdef123456abcdef123456abcdef123456abcdef123456abcdef123456abcdef1234',
    expected: { service: 'ecr', key: 'repository' }
  },
  {
    input: 'arn:aws:lambda:us-east-1:123456789012:function:my-function',
    expected: { service: 'lambda', key: 'function' }
  },
  {
    input: 'arn:aws:lambda:us-east-1:123456789012:function:my-function:PROD',
    expected: { service: 'lambda', key: 'function version' }
  },
  {
    input: 'arn:aws:iam::aws:policy/ReadOnlyAccess',
    expected: { service: 'iam', key: 'policy' }
  },
  {
    input: 'arn:aws:kms:us-east-1:123456789012:alias/my-key',
    expected: { service: 'kms', key: 'alias' }
  },
  {
    input: 'arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab',
    expected: { service: 'kms', key: 'key' }
  },
  {
    input: 'arn:aws:states:us-east-1:123456789012:stateMachine:MyStateMachine',
    expected: { service: 'states', key: 'statemachine' }
  },
  {
    input: 'arn:aws:sqs:us-east-1:123456789012:my-queue',
    expected: { service: 'sqs', key: 'queue' }
  }
]

describe('findResourceTypeForArn', () => {
  for (const test of findResourceTypeForArnTests) {
    const func = test.only ? it.only : it
    func(`should find the right type for ${test.input}`, async () => {
      // Given an ARN
      const arn = test.input

      // When findResourceTypeForArn is called
      const [service, details] = await findResourceTypeForArn(arn)

      // Then it should return the expected service and key
      expect(service).toEqual(test.expected.service)
      expect(details.key).toEqual(test.expected.key)
    })
  }
})

describe('actionsForWhoCan', () => {
  it('if given actions, should return the actions as long as they are valid', async () => {
    // Given a request with valid and invalid actions
    const request: ResourceAccessRequest = {
      resource: 'arn:aws:s3:::my-bucket',
      actions: ['s3:GetObject', 's3:PutObject', 'invalid:Action', 's3:NonExistent']
    }

    // When actionsForWhoCan is called
    const result = await actionsForWhoCan(request)

    // Then it should return only the valid actions
    expect(result).toContain('s3:GetObject')
    expect(result).toContain('s3:PutObject')
    expect(result).not.toContain('invalid:Action')
    expect(result).not.toContain('s3:NonExistent')
  })

  it('if not given actions, should return all actions for the resource type', async () => {
    // Given a request with no actions
    const request = {
      resource: 'arn:aws:s3:::my-bucket',
      actions: []
    }

    // When actionsForWhoCan is called
    const result = await actionsForWhoCan(request)

    // Then it should return some known actions for the resource type
    expect(result).toContain('s3:GetBucketPolicy')
    expect(result).toContain('s3:GetBucketLocation')
    expect(result).toContain('s3:GetBucketPublicAccessBlock')
  })

  it('should return sts assume role actions for IAM roles', async () => {
    // Given a request with no actions
    const request = {
      resource: 'arn:aws:iam::123456789012:role/MyRole',
      actions: []
    }

    // When actionsForWhoCan is called
    const result = await actionsForWhoCan(request)

    // Then it should return some known actions for the resource type
    // Expect some IAM role actions and all three sts assume role actions
    expect(result).toContain('iam:GetRole')
    expect(result).toContain('iam:PassRole')
    expect(result).toContain('sts:AssumeRole'.toLowerCase())
    expect(result).toContain('sts:AssumeRoleWithWebIdentity'.toLowerCase())
    expect(result).toContain('sts:AssumeRoleWithSAML'.toLowerCase())
  })
})
