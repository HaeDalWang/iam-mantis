# A pull request that looks harmless. plan.json next to this file is its real plan;
# see make-plan.sh for how it is made without an AWS account.
terraform {
  required_providers {
    aws = { source = "hashicorp/aws", version = "6.75.0" }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "not-a-key"
  secret_key                  = "not-a-key"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

locals {
  account = "123456789012"
}

# "s3:GetObject" became "s3:*Object" to allow uploads. It also allows deleting.
resource "aws_iam_policy" "reports" {
  name = "reports"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "Reports"
      Effect   = "Allow"
      Action   = "s3:*Object"
      Resource = "arn:aws:s3:::acme-reports/*"
    }]
  })
}

# The condition on the repository got lost: now every repository on GitHub can deploy.
resource "aws_iam_role" "deploy" {
  name = "deploy"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "GitHubActions"
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "arn:aws:iam::${local.account}:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringEquals = { "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com" }
      }
    }]
  })
}

# Renamed from "worker" to "queue_worker". Nothing changes for the role.
resource "aws_iam_role_policy" "queue_worker" {
  name = "queue-worker"
  role = "worker"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sqs:ReceiveMessage", "sqs:DeleteMessage"]
      Resource = "arn:aws:sqs:us-east-1:${local.account}:jobs"
    }]
  })
}

# A new policy and its attachment. The ARN is not known yet, but the policy is.
resource "aws_iam_policy" "metrics" {
  name = "metrics"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "Metrics"
      Effect   = "Allow"
      Action   = "cloudwatch:PutMetricData"
      Resource = "*"
    }]
  })
}

resource "aws_iam_role_policy_attachment" "metrics" {
  role       = "worker"
  policy_arn = aws_iam_policy.metrics.arn
}

# The content of AWS managed policies is not in a plan.
resource "aws_iam_role_policy_attachment" "audit" {
  role       = "audit"
  policy_arn = "arn:aws:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_lambda_permission" "upload" {
  statement_id   = "Upload"
  function_name  = "thumbnail"
  action         = "lambda:InvokeFunction"
  principal      = "s3.amazonaws.com"
  source_arn     = "arn:aws:s3:::acme-uploads"
  source_account = local.account
}

resource "aws_cloudwatch_log_group" "worker" {
  name = "/app/worker"
}
