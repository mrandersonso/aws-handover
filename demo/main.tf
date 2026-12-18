# A small "orphaned" web shop for demonstrating aws-handover. Create, scan, destroy the same day.
# It plants four risks that expose nothing (see README.md). Runs about $0.09 an hour.

terraform {
  required_version = ">= 1.5"
  required_providers {
    aws    = { source = "hashicorp/aws", version = ">= 5.0" }
    random = { source = "hashicorp/random", version = ">= 3.5" }
  }
}

variable "profile" {
  description = "AWS CLI profile with rights to create the demo"
  type        = string
  default     = "handover-builder"
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "zone_name" {
  description = "Made-up DNS zone; nothing on the internet points at it (Route 53 refuses example.com)"
  type        = string
  default     = "awshandover-demo-shop.com"
}

provider "aws" {
  region  = var.region
  profile = var.profile
  default_tags {
    tags = { Project = "aws-handover-demo" }
  }
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_ami" "al2023" {
  most_recent = true
  owners      = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023.*-kernel-*-x86_64"]
  }
}

locals {
  azs = slice(data.aws_availability_zones.available.names, 0, 2)
}

# Network: public subnets for the load balancer, private ones for servers and database. No NAT.

resource "aws_vpc" "shop" {
  cidr_block           = "10.20.0.0/16"
  enable_dns_hostnames = true
  tags                 = { Name = "shop-prod" }
}

resource "aws_internet_gateway" "shop" {
  vpc_id = aws_vpc.shop.id
}

resource "aws_subnet" "public" {
  count             = 2
  vpc_id            = aws_vpc.shop.id
  cidr_block        = "10.20.${count.index}.0/24"
  availability_zone = local.azs[count.index]
  tags              = { Name = "shop-public-${count.index + 1}" }
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.shop.id
  cidr_block        = "10.20.${count.index + 10}.0/24"
  availability_zone = local.azs[count.index]
  tags              = { Name = "shop-private-${count.index + 1}" }
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.shop.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.shop.id
  }
}

resource "aws_route_table_association" "public" {
  count          = 2
  subnet_id      = aws_subnet.public[count.index].id
  route_table_id = aws_route_table.public.id
}

resource "aws_security_group" "alb" {
  name        = "shop-alb"
  description = "Web traffic to the load balancer"
  vpc_id      = aws_vpc.shop.id
  ingress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
  egress {
    from_port   = 80
    to_port     = 80
    protocol    = "tcp"
    cidr_blocks = [aws_vpc.shop.cidr_block]
  }
}

resource "aws_security_group" "web" {
  name        = "shop-web"
  description = "Web servers"
  vpc_id      = aws_vpc.shop.id
  ingress {
    from_port       = 80
    to_port         = 80
    protocol        = "tcp"
    security_groups = [aws_security_group.alb.id]
  }
  # PLANTED RISK: SSH open to the internet. Harmless here: the servers have no public IP and no
  # key pair.
  ingress {
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_security_group" "db" {
  name        = "shop-db"
  description = "Database: allows nothing in"
  vpc_id      = aws_vpc.shop.id
}

# Two web servers behind a load balancer.

resource "aws_instance" "web" {
  count                       = 2
  ami                         = data.aws_ami.al2023.id
  instance_type               = "t3.micro"
  subnet_id                   = aws_subnet.private[count.index].id
  vpc_security_group_ids      = [aws_security_group.web.id]
  associate_public_ip_address = false
  credit_specification {
    cpu_credits = "standard"
  }
  metadata_options {
    http_tokens = "required"
  }
  user_data = <<-SCRIPT
    #!/bin/bash
    mkdir -p /srv/www && echo "aws-handover demo shop" > /srv/www/index.html
    cd /srv/www && nohup python3 -m http.server 80 >/dev/null 2>&1 &
  SCRIPT
  tags      = { Name = "shop-web" }
}

resource "aws_lb" "shop" {
  name               = "shop-alb"
  load_balancer_type = "application"
  subnets            = aws_subnet.public[*].id
  security_groups    = [aws_security_group.alb.id]
}

resource "aws_lb_target_group" "web" {
  name     = "shop-web"
  port     = 80
  protocol = "HTTP"
  vpc_id   = aws_vpc.shop.id
  health_check {
    path = "/"
  }
}

resource "aws_lb_target_group_attachment" "web" {
  count            = 2
  target_group_arn = aws_lb_target_group.web.arn
  target_id        = aws_instance.web[count.index].id
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.shop.arn
  port              = 80
  protocol          = "HTTP"
  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}

# Data stores.

resource "random_password" "db" {
  length  = 24
  special = false
}

resource "aws_db_subnet_group" "shop" {
  name       = "shop-db"
  subnet_ids = aws_subnet.private[*].id
}

resource "aws_db_instance" "shop" {
  identifier             = "shop-db"
  engine                 = "postgres"
  instance_class         = "db.t3.micro"
  allocated_storage      = 20
  storage_type           = "gp2"
  storage_encrypted      = true
  username               = "shopadmin"
  password               = random_password.db.result
  db_subnet_group_name   = aws_db_subnet_group.shop.name
  vpc_security_group_ids = [aws_security_group.db.id]
  # PLANTED RISKS: marked public (but in private subnets, and its security group allows nothing
  # in) and automated backups off (there is no real data).
  publicly_accessible     = true
  backup_retention_period = 0
  skip_final_snapshot     = true
  deletion_protection     = false
  apply_immediately       = true
}

# PLANTED RISK: no point-in-time recovery (the default).
resource "aws_dynamodb_table" "sessions" {
  name         = "shop-sessions"
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "id"
  attribute {
    name = "id"
    type = "S"
  }
}

resource "aws_sqs_queue" "orders" {
  name = "shop-orders"
}

resource "random_id" "bucket" {
  byte_length = 4
}

resource "aws_s3_bucket" "assets" {
  bucket        = "shop-assets-${random_id.bucket.hex}"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "assets" {
  bucket                  = aws_s3_bucket.assets.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

# DNS in front. (No CloudFront: AWS refuses new CloudFront resources until an account is
# verified through AWS Support, which blocks a fresh or long-idle demo account.)

resource "aws_route53_zone" "shop" {
  name          = var.zone_name
  force_destroy = true
}

resource "aws_route53_record" "api" {
  zone_id = aws_route53_zone.shop.zone_id
  name    = "api.${var.zone_name}"
  type    = "A"
  alias {
    name                   = aws_lb.shop.dns_name
    zone_id                = aws_lb.shop.zone_id
    evaluate_target_health = false
  }
}

output "load_balancer_dns" {
  value = aws_lb.shop.dns_name
}
