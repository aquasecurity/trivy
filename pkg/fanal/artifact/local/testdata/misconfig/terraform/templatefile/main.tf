resource "aws_s3_bucket" "asd" {
  bucket = templatefile("${path.module}/bucket-name.tftpl", { env = "prod" })
}
