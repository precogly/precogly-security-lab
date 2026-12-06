# The findings box: runs cloudflared now, and the findings app from MVP step 3
# (docs/mvp.md). The tunnel lives here rather than on the instance so a
# compromised target holds no tunnel credential (D17).

resource "aws_iam_role" "findings" {
  name = "${var.project}-findings"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

# Read the tunnel token, and nothing else outside SSM.
resource "aws_iam_role_policy" "findings_tunnel_token" {
  name = "read-tunnel-token"
  role = aws_iam_role.findings.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = aws_secretsmanager_secret.tunnel_token.arn
    }]
  })
}

resource "aws_iam_role_policy_attachment" "findings_ssm" {
  role       = aws_iam_role.findings.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "findings" {
  name = "${var.project}-findings"
  role = aws_iam_role.findings.name
}

resource "aws_instance" "findings" {
  ami = data.aws_ssm_parameter.ubuntu_2604_amd64.insecure_value

  # Arbitrary: the smallest size that runs cloudflared and the SSM agent. The
  # findings app in step 3 will need more.
  instance_type = "t3.nano"

  subnet_id              = aws_subnet.public_a.id
  vpc_security_group_ids = [aws_security_group.findings.id]
  iam_instance_profile   = aws_iam_instance_profile.findings.name

  # Dials out with no NAT, accepts nothing; see precogly.tf.
  associate_public_ip_address = true

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_type = "gp3"
    volume_size = 8
    encrypted   = true
  }

  user_data = templatefile("${path.module}/findings-user-data.sh.tftpl", {
    region           = var.region
    token_secret_arn = aws_secretsmanager_secret.tunnel_token.arn
  })

  user_data_replace_on_change = true

  # The token must be in the secret before the box boots and reads it.
  depends_on = [aws_secretsmanager_secret_version.tunnel_token]

  lifecycle {
    # As in precogly.tf: image updates are a deliberate -replace.
    ignore_changes = [ami]
  }

  tags = { Name = "${var.project}-findings" }
}
