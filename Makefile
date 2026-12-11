
FIREWALL_USER := mcpfirewall
INSTALL_DIR := /opt/mcpfirewall
DATA_DIR := /var/lib/mcpfirewall
LOG_DIR := /var/log/mcpfirewall
SERVICE_FILE := /etc/systemd/system/mcpfirewall.service

IPTABLES := iptables

.PHONY: install configure unconfigure check-root

check-root:
	@if [ "$$(id -u)" -ne 0 ]; then \
		echo "Please run this command using sudo."; \
		exit 1; \
	fi

# Install user, directories, files and systemd service
install: check-root
	@echo "Creating service user..."
	@getent passwd $(FIREWALL_USER) >/dev/null || \
		useradd --system \
			--create-home \
			--home-dir $(DATA_DIR) \
			--shell /usr/sbin/nologin \
			$(FIREWALL_USER)

	@echo "Creating directories..."
	install -d -o root -g root -m 755 $(INSTALL_DIR)
	install -d -o $(FIREWALL_USER) -g $(FIREWALL_USER) -m 750 $(LOG_DIR)
	install -d -o $(FIREWALL_USER) -g $(FIREWALL_USER) -m 700 $(DATA_DIR)
	install -d -o $(FIREWALL_USER) -g $(FIREWALL_USER) -m 700 $(DATA_DIR)/.mitmproxy

	@echo "Installing firewall files..."
	install -o root -g root -m 644 mcp_logger $(INSTALL_DIR)/logger.py
	install -o root -g root -m 644 blacklist.json $(INSTALL_DIR)/blacklist.json
	install -o root -g root -m 644 mcpfirewall.service $(SERVICE_FILE)

	@echo "Reloading systemd..."
	systemctl daemon-reload
	systemctl enable --now mcpfirewall

	@echo "Installation complete."


# Redirect outgoing HTTP and HTTPS traffic through mitmproxy
configure: check-root
	@echo "Configuring iptables..."

	@if ! $(IPTABLES) -t nat -C OUTPUT -o lo -j RETURN 2>/dev/null; then \
		$(IPTABLES) -t nat -I OUTPUT 1 -o lo -j RETURN; \
	fi

	@if ! $(IPTABLES) -t nat -C OUTPUT \
		-p tcp --dport 80 \
		-m owner ! --uid-owner $(FIREWALL_USER) \
		-j REDIRECT --to-ports 8080 2>/dev/null; then \
		$(IPTABLES) -t nat -A OUTPUT \
			-p tcp --dport 80 \
			-m owner ! --uid-owner $(FIREWALL_USER) \
			-j REDIRECT --to-ports 8080; \
	fi

	@if ! $(IPTABLES) -t nat -C OUTPUT \
		-p tcp --dport 443 \
		-m owner ! --uid-owner $(FIREWALL_USER) \
		-j REDIRECT --to-ports 8080 2>/dev/null; then \
		$(IPTABLES) -t nat -A OUTPUT \
			-p tcp --dport 443 \
			-m owner ! --uid-owner $(FIREWALL_USER) \
			-j REDIRECT --to-ports 8080; \
	fi

	@echo "Network redirection enabled."


# Remove firewall redirection rules
unconfigure: check-root
	@echo "Removing iptables rules..."

	@while $(IPTABLES) -t nat -C OUTPUT \
		-p tcp --dport 80 \
		-m owner ! --uid-owner $(FIREWALL_USER) \
		-j REDIRECT --to-ports 8080 2>/dev/null; do \
		$(IPTABLES) -t nat -D OUTPUT \
			-p tcp --dport 80 \
			-m owner ! --uid-owner $(FIREWALL_USER) \
			-j REDIRECT --to-ports 8080; \
	done

	@while $(IPTABLES) -t nat -C OUTPUT \
		-p tcp --dport 443 \
		-m owner ! --uid-owner $(FIREWALL_USER) \
		-j REDIRECT --to-ports 8080 2>/dev/null; do \
		$(IPTABLES) -t nat -D OUTPUT \
			-p tcp --dport 443 \
			-m owner ! --uid-owner $(FIREWALL_USER) \
			-j REDIRECT --to-ports 8080; \
	done

	@while $(IPTABLES) -t nat -C OUTPUT -o lo -j RETURN 2>/dev/null; do \
		$(IPTABLES) -t nat -D OUTPUT -o lo -j RETURN; \
	done

	@echo "Network redirection disabled."

