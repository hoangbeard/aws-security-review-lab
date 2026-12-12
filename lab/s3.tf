# F03: Block Public Access is off. No public policy or ACL is added, so nothing is actually public.
# F04: versioning is not enabled.
# F05: no bucket policy requires TLS.
resource "aws_s3_bucket" "data" {
  bucket_prefix = "${local.name}-data-"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "data" {
  bucket = aws_s3_bucket.data.id

  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}
