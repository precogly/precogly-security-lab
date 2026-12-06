# The findings store: Postgres on the findings box, its data on a volume of its
# own, written by `lab` on the scanner box as lab_writer.
#
# The box is replaced by any edit to its user data, which would take a root
# volume's data with it. This volume is detached and attached to the
# replacement instead, so the findings survive.

locals {
  # Fixed, so the connection secret can name the host before the box exists.
  # A replaced box comes back at the same address: Terraform destroys the old
  # instance before creating the new one. Arbitrary within the subnet; AWS
  # reserves the first four addresses.
  findings_private_ip = cidrhost(aws_subnet.public_a.cidr_block, 10)
}

resource "aws_ebs_volume" "findings_data" {
  availability_zone = aws_subnet.public_a.availability_zone
  type              = "gp3"
  # Arbitrary. A backend report of 898 findings is under 1 MB of rows.
  size      = 8
  encrypted = true

  lifecycle {
    # Destroying it loses every stored finding; nothing else holds them.
    prevent_destroy = true
  }

  tags = { Name = "${var.project}-findings-data" }
}

resource "aws_volume_attachment" "findings_data" {
  device_name = "/dev/sdf"
  volume_id   = aws_ebs_volume.findings_data.id
  instance_id = aws_instance.findings.id

  # When the box is replaced, stop it before detaching, so Postgres shuts down
  # cleanly instead of losing its volume mid-write.
  stop_instance_before_detaching = true
}

resource "random_password" "findings_writer" {
  length = 40
  # Letters and digits only: the value goes into a libpq connection string
  # and a psql variable, and neither then needs quoting.
  special = false
}

# What `lab` needs to connect: host, port, database, role and password.
resource "aws_secretsmanager_secret" "findings_db" {
  name = "${var.project}/findings-db"
  # As for the host keys (scanner.tf): no recovery window, so a destroy and
  # re-apply can reuse the name at once.
  recovery_window_in_days = 0
}

resource "aws_secretsmanager_secret_version" "findings_db" {
  secret_id = aws_secretsmanager_secret.findings_db.id
  secret_string = jsonencode({
    host     = local.findings_private_ip
    port     = 5432
    dbname   = "findings"
    username = "lab_writer"
    password = random_password.findings_writer.result
  })
}

# The findings box sets lab_writer's password from the secret at every boot.
resource "aws_iam_role_policy" "findings_db_secret" {
  name = "read-findings-db"
  role = aws_iam_role.findings.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = aws_secretsmanager_secret.findings_db.arn
    }]
  })
}

# The scanner box connects with it. lab_writer can only insert (see
# findings-schema.sql), so this password cannot read or change stored rows.
resource "aws_iam_role_policy" "scanner_findings_db" {
  name = "read-findings-db"
  role = aws_iam_role.scanner.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "secretsmanager:GetSecretValue"
      Resource = aws_secretsmanager_secret.findings_db.arn
    }]
  })
}
