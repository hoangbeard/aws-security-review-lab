# An isolated VPC with no internet gateway and no NAT: nothing here is reachable from the internet.
resource "aws_vpc" "lab" {
  cidr_block = "10.20.0.0/16"

  tags = { Name = local.name }
}

# Not every availability zone offers every instance type.
data "aws_ec2_instance_type_offerings" "lab" {
  location_type = "availability-zone"

  filter {
    name   = "instance-type"
    values = [local.instance_type]
  }
}

resource "aws_subnet" "lab" {
  vpc_id            = aws_vpc.lab.id
  cidr_block        = "10.20.1.0/24"
  availability_zone = sort(data.aws_ec2_instance_type_offerings.lab.locations)[0]

  tags = { Name = local.name }
}

# F06: SSH is open to the whole internet.
resource "aws_security_group" "ssh_open" {
  name        = "${local.name}-ssh-open"
  description = "Deliberately allows SSH from anywhere"
  vpc_id      = aws_vpc.lab.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_from_anywhere" {
  security_group_id = aws_security_group.ssh_open.id
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
}

data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

# F07: IMDSv1 is allowed.
# F08: the root volume is not encrypted.
# The instance has no public IP, no key pair and no instance profile.
resource "aws_instance" "lab" {
  ami                         = data.aws_ssm_parameter.al2023_arm64.value
  instance_type               = local.instance_type
  subnet_id                   = aws_subnet.lab.id
  vpc_security_group_ids      = [aws_security_group.ssh_open.id]
  associate_public_ip_address = false

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = "optional"
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 8
    encrypted   = false
  }

  # Avoids surplus CPU credit charges.
  credit_specification {
    cpu_credits = "standard"
  }

  tags = { Name = local.name }
}
