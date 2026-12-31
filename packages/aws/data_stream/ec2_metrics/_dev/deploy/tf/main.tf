variable "TEST_RUN_ID" {
  default = "detached"
}

provider "aws" {
  default_tags {
    tags = {
      environment  = var.ENVIRONMENT
      repo         = var.REPO
      branch       = var.BRANCH
      build        = var.BUILD_ID
      created_date = var.CREATED_DATE

      division = "engineering"
      org      = "obs"
      team     = "obs-ds-hosted-services"
      project  = "integrations-aws-package"
    }
  }
}

resource "aws_instance" "i" {
  ami           = data.aws_ami.latest-amzn.id
  monitoring    = true
  instance_type = "t1.micro"
  tags = {
    Name = "elastic-package-test-${var.TEST_RUN_ID}"
  }
}

data "aws_ami" "latest-amzn" {
  most_recent = true
  owners      = ["amazon"] # AWS

  filter {
    name   = "name"
    values = ["amzn2-ami-minimal-hvm-*-ebs"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}
