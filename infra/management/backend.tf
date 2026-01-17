terraform {
  backend "s3" {
    bucket       = "security-auto-remediator-terraform"
    key          = "management/terraform.tfstate"
    region       = "us-east-1"
    encrypt      = true
    use_lockfile = true

  }
}
