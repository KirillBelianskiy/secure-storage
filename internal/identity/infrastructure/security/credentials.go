package security

type Credentials struct{}

func (Credentials) HashPassword(password string) (string, error) { return HashPassword(password) }
func (Credentials) VerifyPassword(password, hash string) (bool, error) {
	return VerifyPassword(password, hash)
}
func (Credentials) GenerateToken() (string, error) { return GenerateToken() }
func (Credentials) HashToken(token string) string  { return HashToken(token) }
