terraform {
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "6.74.0"
    }
  }
}

provider "aws" {
  region                      = "us-east-1"
  access_key                  = "test"
  secret_key                  = "test"
  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "aws_s3_bucket" "counted" {
  count  = 1
  bucket = "counted"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "counted" {
  count  = 1
  bucket = aws_s3_bucket.counted[0].id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = "arn:aws:kms:us-east-1:123456789012:key/test"
      sse_algorithm     = "aws:kms"
    }
  }
}

resource "aws_s3_bucket" "keyed" {
  for_each = toset(["a.b"])
  bucket   = "keyed"
}

resource "aws_s3_bucket_server_side_encryption_configuration" "keyed" {
  for_each = toset(["a.b"])
  bucket   = aws_s3_bucket.keyed["a.b"].id

  rule {
    apply_server_side_encryption_by_default {
      kms_master_key_id = "arn:aws:kms:us-east-1:123456789012:key/test"
      sse_algorithm     = "aws:kms"
    }
  }
}

module "plain" {
  source = "./modules/sse"
  bucket = "plain"
}

module "counted" {
  source = "./modules/sse"
  count  = 1
  bucket = "module-counted"
}

module "keyed" {
  source   = "./modules/sse"
  for_each = toset(["a.b"])
  bucket   = "module-keyed"
}
