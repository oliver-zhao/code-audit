# Sample for the SARIF import tests: a bucket readable by everyone.
resource "aws_s3_bucket" "reports" {
  bucket = "example-reports-bucket"
  acl    = "public-read"
}

resource "aws_s3_bucket_versioning" "reports" {
  bucket = aws_s3_bucket.reports.id
  versioning_configuration {
    status = "Disabled"
  }
}
