import { iamActionDetails } from '@actsecurity/iam-data'
import type {
  AllowedConditionExpression,
  EvaluationResult,
  IgnoredConditions,
  RequestAnalysis,
  RunSimulationResults
} from '@actsecurity/iam-simulate'

const accessPointTypes = ['accesspoint', 'accesspointobject']
const bucketTypes = ['bucket', 'object']

/**
 * Check whether S3 forwards an access point request for this action to the underlying bucket.
 *
 * GetObject and ListBucket reach the bucket. GetAccessPointPolicy and TagResource act on the
 * access point itself.
 *
 * @param service the service prefix of the action
 * @param action the action name without the service prefix
 * @returns true if the bucket policy also applies to the action
 */
export async function actionReachesBucket(service: string, action: string): Promise<boolean> {
  const { resourceTypes } = await iamActionDetails(service, action)
  const names = resourceTypes.map(({ name }) => name)
  return (
    names.some((name) => bucketTypes.includes(name)) &&
    names.every((name) => bucketTypes.includes(name) || accessPointTypes.includes(name))
  )
}

/**
 * Keep only the access that the underlying bucket also permits.
 *
 *   access point allows + bucket permits        -> Allowed, with the conditions of both
 *   access point allows + bucket does not permit -> denied, explained by the bucket
 *   access point denies                          -> unchanged, the bucket is not evaluated
 *
 * @param accessPointResult the result of the request against the access point
 * @param accessPointResource the requested access point resource
 * @param simulateBucket evaluates the bucket for an access point resource, or returns undefined
 *   when the resource has no bucket equivalent
 * @param requireBucketPolicyAllow whether the bucket policy itself must allow the request
 * @returns the combined result, or the bucket's error when its simulation fails
 */
export async function requireBucketPermission(
  accessPointResult: RunSimulationResults,
  accessPointResource: string,
  simulateBucket: (accessPointResource: string) => Promise<RunSimulationResults | undefined>,
  requireBucketPolicyAllow: boolean
): Promise<RunSimulationResults> {
  if (accessPointResult.resultType === 'error') {
    return accessPointResult
  }

  if (accessPointResult.resultType === 'single') {
    const { analysis } = accessPointResult.result
    if (analysis.result !== 'Allowed') {
      return accessPointResult
    }
    const bucketResult = await simulateBucket(accessPointResource)
    if (!bucketResult) {
      return accessPointResult
    }
    if (bucketResult.resultType === 'error') {
      return bucketResult
    }
    const combined = combineAnalyses(analysis, analysesOf(bucketResult), requireBucketPolicyAllow)
    return {
      ...accessPointResult,
      overallResult: combined.result,
      result: { ...accessPointResult.result, analysis: combined }
    }
  }

  const results: typeof accessPointResult.results = []
  for (const patternResult of accessPointResult.results) {
    const bucketResult =
      patternResult.analysis.result === 'Allowed'
        ? await simulateBucket(patternResult.resourcePattern)
        : undefined
    if (!bucketResult) {
      results.push(patternResult)
      continue
    }
    if (bucketResult.resultType === 'error') {
      return bucketResult
    }
    results.push({
      ...patternResult,
      analysis: combineAnalyses(
        patternResult.analysis,
        analysesOf(bucketResult),
        requireBucketPolicyAllow
      )
    })
  }
  return {
    ...accessPointResult,
    overallResult: overallResult(results.map(({ analysis }) => analysis)),
    results
  }
}

function analysesOf(
  result: Exclude<RunSimulationResults, { resultType: 'error' }>
): RequestAnalysis[] {
  return result.resultType === 'single'
    ? [result.result.analysis]
    : result.results.map(({ analysis }) => analysis)
}

function combineAnalyses(
  accessPoint: RequestAnalysis,
  bucketAnalyses: RequestAnalysis[],
  requireBucketPolicyAllow: boolean
): RequestAnalysis {
  const permitted = bucketAnalyses.filter(
    (bucket) =>
      bucket.result === 'Allowed' && (!requireBucketPolicyAllow || bucketPolicyAllows(bucket))
  )
  if (permitted.length === 0) {
    return deniedByBucket(accessPoint, bucketAnalyses)
  }

  const conditions = combineConditions('and', [
    accessPoint.conditions,
    combineConditions(
      'or',
      permitted.map((bucket) => bucket.conditions)
    )
  ])
  return {
    ...accessPoint,
    conditions,
    ignoredConditions: mergeIgnoredConditions([accessPoint, ...permitted]),
    ignoredRoleSessionName:
      accessPoint.ignoredRoleSessionName ||
      permitted.every((bucket) => bucket.ignoredRoleSessionName)
  }
}

function bucketPolicyAllows({ resourceAnalysis }: RequestAnalysis): boolean {
  return resourceAnalysis?.result === 'Allowed' || resourceAnalysis?.result === 'AllowedForAccount'
}

/**
 * Replace the resource side of an allowed access point analysis with the bucket's denial. The
 * principal side stays, because the bucket is evaluated without the principal's own policies.
 *
 * @param accessPoint the allowed access point analysis
 * @param bucketAnalyses the bucket analyses, none of which permits the request
 * @returns the denied analysis
 */
function deniedByBucket(
  accessPoint: RequestAnalysis,
  bucketAnalyses: RequestAnalysis[]
): RequestAnalysis {
  const bucket =
    bucketAnalyses.find(({ result }) => result !== 'ExplicitlyDenied') ?? bucketAnalyses[0]
  const { conditions: _conditions, ...principalSide } = accessPoint
  return {
    ...principalSide,
    result: bucket?.result === 'ExplicitlyDenied' ? 'ExplicitlyDenied' : 'ImplicitlyDenied',
    sameAccount: bucket?.sameAccount ?? accessPoint.sameAccount,
    resourceAllowRequired: bucket?.result === 'Allowed' ? true : bucket?.resourceAllowRequired,
    resourceAnalysis: bucket?.resourceAnalysis,
    rcpAnalysis: bucket?.rcpAnalysis,
    ignoredConditions: bucket?.ignoredConditions,
    blockedBy: bucket?.blockedBy?.length ? bucket.blockedBy : ['resource']
  }
}

/**
 * Combine Discovery conditions. An absent expression always holds.
 *
 * @param operator how the expressions relate
 * @param expressions the expressions to combine
 * @returns the combined expression, or undefined when it always holds
 */
function combineConditions(
  operator: 'and' | 'or',
  expressions: (AllowedConditionExpression | undefined)[]
): AllowedConditionExpression | undefined {
  const constraints = expressions.filter(
    (expression) => expression !== undefined && expression.conditionType !== 'always'
  )
  if (operator === 'or' && constraints.length < expressions.length) {
    return undefined
  }
  return constraints.length > 1
    ? { conditionType: 'group', operator, conditions: constraints }
    : constraints[0]
}

function mergeIgnoredConditions(analyses: RequestAnalysis[]): IgnoredConditions | undefined {
  const merged: IgnoredConditions = {}
  for (const { ignoredConditions } of analyses) {
    for (const policyType of Object.keys(ignoredConditions ?? {}) as (keyof IgnoredConditions)[]) {
      const { allow = [], deny = [] } = ignoredConditions![policyType]!
      const existing = merged[policyType]
      merged[policyType] = {
        allow: [...(existing?.allow ?? []), ...allow],
        deny: [...(existing?.deny ?? []), ...deny]
      }
    }
  }
  return Object.keys(merged).length > 0 ? merged : undefined
}

function overallResult(analyses: RequestAnalysis[]): EvaluationResult {
  if (analyses.some(({ result }) => result === 'Allowed')) {
    return 'Allowed'
  }
  return analyses.length > 0 && analyses.every(({ result }) => result === 'ExplicitlyDenied')
    ? 'ExplicitlyDenied'
    : 'ImplicitlyDenied'
}
