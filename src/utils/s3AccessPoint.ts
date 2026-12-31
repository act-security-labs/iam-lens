import { splitArnParts } from '@actsecurity/iam-utils'

/**
 * Get the ARN of the S3 access point that an ARN refers to.
 *
 * @param arn an access point ARN, or the ARN of an object behind one: accesspoint/<name>/object/<key>
 * @returns the access point ARN, or undefined when the ARN is not for an S3 access point
 */
export function s3AccessPointArn(arn: string): string | undefined {
  const { service, resourceType } = splitArnParts(arn)
  if (service !== 's3' || resourceType !== 'accesspoint') {
    return undefined
  }
  return arn.split('/').slice(0, 2).join('/')
}

/**
 * Translate an access point ARN to the bucket ARN that a bucket policy uses for the same request.
 *
 * accesspoint/reports              -> arn:aws:s3:::my-bucket
 * accesspoint/reports/object/a.csv -> arn:aws:s3:::my-bucket/a.csv
 *
 * @param arn an access point ARN, or the ARN of an object behind one
 * @param bucketName the bucket the access point is attached to
 * @returns the matching bucket or object ARN, or undefined when the ARN has another shape
 */
export function bucketArnForAccessPointArn(arn: string, bucketName: string): string | undefined {
  const accessPointArn = s3AccessPointArn(arn)
  if (!accessPointArn) {
    return undefined
  }
  const bucketArn = `arn:${splitArnParts(arn).partition}:s3:::${bucketName}`
  const objectPrefix = `${accessPointArn}/object/`
  if (arn === accessPointArn) {
    return bucketArn
  }
  return arn.startsWith(objectPrefix) ? `${bucketArn}/${arn.slice(objectPrefix.length)}` : undefined
}
