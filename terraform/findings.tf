# The findings box: runs cloudflared, the findings store's Postgres
# (findings_store.tf) and the findings app (app/). The tunnel lives here rather
# than on the instance so a compromised target holds no tunnel credential (docs/design.md, "Access").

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

  # Arbitrary: room for Postgres beside cloudflared and the SSM agent. A
  # t3.nano has 0.5 GB of memory.
  instance_type = "t3.small"

  subnet_id              = aws_subnet.public_a.id
  private_ip             = local.findings_private_ip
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

  # Gzipped, because the script with the schema inside it is over EC2's 16 KB
  # limit on user data (17.3 KB on 2026-12-06). cloud-init detects the gzip and
  # unpacks it before running the script.
  user_data_base64 = base64gzip(templatefile("${path.module}/findings-user-data.sh.tftpl", {
    region           = var.region
    token_secret_arn = aws_secretsmanager_secret.tunnel_token.arn
    db_secret_arn    = aws_secretsmanager_secret.findings_db.arn
    data_volume_id   = aws_ebs_volume.findings_data.id
    schema           = file("${path.module}/findings-schema.sql")
    access_team      = var.access_team
    access_aud       = cloudflare_zero_trust_access_application.findings.aud
  }))

  user_data_replace_on_change = true

  # Both secrets must hold their values before the box boots and reads them.
  depends_on = [
    aws_secretsmanager_secret_version.tunnel_token,
    aws_secretsmanager_secret_version.findings_db,
  ]

  lifecycle {
    # As in precogly.tf: image updates are a deliberate -replace.
    ignore_changes = [ami]
  }

  tags = { Name = "${var.project}-findings" }
}
